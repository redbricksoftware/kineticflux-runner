use serde::{Deserialize, Deserializer, Serialize};

macro_rules! wire_enum {
    (
        writer: $Writer:ident,
        reader: $Reader:ident,
        variants: [ $( $Var:ident => $Wire:literal ),+ $(,)? ]
    ) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $Writer {
            $(
                #[serde(rename = $Wire)]
                $Var,
            )+
        }

        impl $Writer {
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$Var => $Wire, )+
                }
            }
        }

        /// Reader enum with `Unknown(String)` catch-all.
        /// Intentionally does NOT implement `Serialize` so unknown values can never be re-emitted.
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub enum $Reader {
            $( $Var, )+
            Unknown(String),
        }

        impl $Reader {
            pub fn as_str(&self) -> &str {
                match self {
                    $( Self::$Var => $Wire, )+
                    Self::Unknown(raw) => raw.as_str(),
                }
            }

            pub fn is_unknown(&self) -> bool {
                matches!(self, Self::Unknown(_))
            }
        }

        impl<'de> Deserialize<'de> for $Reader {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let s = String::deserialize(deserializer)?;
                Ok(match s.as_str() {
                    $( $Wire => Self::$Var, )+
                    _ => Self::Unknown(s),
                })
            }
        }

        impl From<$Writer> for $Reader {
            fn from(value: $Writer) -> Self {
                match value {
                    $( $Writer::$Var => Self::$Var, )+
                }
            }
        }
    };
}

wire_enum! {
    writer: RunStatus,
    reader: RunStatusRead,
    variants: [
        Queued => "QUEUED",
        Running => "RUNNING",
        Succeeded => "SUCCEEDED",
        Failed => "FAILED",
        TimedOut => "TIMED_OUT",
        Cancelled => "CANCELLED",
    ]
}

wire_enum! {
    writer: TerminalRunStatus,
    reader: TerminalRunStatusRead,
    variants: [
        Succeeded => "SUCCEEDED",
        Failed => "FAILED",
        TimedOut => "TIMED_OUT",
        Cancelled => "CANCELLED",
    ]
}

wire_enum! {
    writer: RunPriorityTier,
    reader: RunPriorityTierRead,
    variants: [
        High => "HIGH",
        Default => "DEFAULT",
        Low => "LOW",
    ]
}

wire_enum! {
    writer: RunQueueName,
    reader: RunQueueNameRead,
    variants: [
        RunsDefault => "runs-default",
        RunsHigh => "runs-high",
        RunsLow => "runs-low",
    ]
}

wire_enum! {
    writer: FlowRunKind,
    reader: FlowRunKindRead,
    variants: [
        Full => "FULL",
        Partial => "PARTIAL",
        SingleVertex => "SINGLE_VERTEX",
    ]
}

wire_enum! {
    writer: VertexResultStatus,
    reader: VertexResultStatusRead,
    variants: [
        Pending => "PENDING",
        Building => "BUILDING",
        Built => "BUILT",
        Cached => "CACHED",
        Failed => "FAILED",
        FailedHandled => "FAILED_HANDLED",
        Skipped => "SKIPPED",
        TimedOut => "TIMED_OUT",
        Cancelled => "CANCELLED",
    ]
}

wire_enum! {
    writer: VertexSkipReason,
    reader: VertexSkipReasonRead,
    variants: [
        UpstreamFailed => "upstream-failed",
        UpstreamCancelled => "upstream-cancelled",
        ReusedFromPriorRun => "reused-from-prior-run",
        ConditionalBranchNotTaken => "conditional-branch-not-taken",
    ]
}

wire_enum! {
    writer: LoopIterationStatus,
    reader: LoopIterationStatusRead,
    variants: [
        Built => "BUILT",
        Failed => "FAILED",
        Cancelled => "CANCELLED",
    ]
}

wire_enum! {
    writer: RunEventCategory,
    reader: RunEventCategoryRead,
    variants: [
        Terminal => "terminal",
        Content => "content",
    ]
}

wire_enum! {
    writer: ContentBlockErrorReason,
    reader: ContentBlockErrorReasonRead,
    variants: [
        Cancelled => "cancelled",
        ParsingError => "parsing-error",
        ToolError => "tool-error",
        ReportedUnknown => "unknown",
    ]
}

wire_enum! {
    writer: LogLevel,
    reader: LogLevelRead,
    variants: [
        Debug => "debug",
        Info => "info",
        Warn => "warn",
        Error => "error",
    ]
}

wire_enum! {
    writer: TierKey,
    reader: TierKeyRead,
    variants: [
        Swift => "SWIFT",
        Focus => "FOCUS",
        Deep => "DEEP",
    ]
}

wire_enum! {
    writer: ProviderSource,
    reader: ProviderSourceRead,
    variants: [
        KfTier => "KF_TIER",
        Byo => "BYO",
        Platform => "PLATFORM",
        PlatformCostCenter => "PLATFORM_COST_CENTER",
    ]
}

/// Discriminant enum for the 14 `RunEventV1` variants (compile-time parity with `RunEventV1.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunEventType {
    RunStarted,
    VertexStarted,
    VertexRetrying,
    VertexBuilt,
    VertexFailed,
    VertexFailedHandled,
    VertexCancelled,
    VertexSkipped,
    LoopIterationStarted,
    LoopIterationFinished,
    RunFinished,
    Log,
    LogTruncated,
    VertexContentBlock,
}
