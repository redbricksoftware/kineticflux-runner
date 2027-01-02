//! Canonical Redis key, channel, and BullMQ queue constants (13 entries).

pub const RUN_EVENTS_STREAM_KEY: &str = "kf:run-events";
pub const RUN_EVENTS_CHANNEL_PREFIX: &str = "kf:run:";
pub const RUN_CANCEL_REQUEST_KEY_PREFIX: &str = "kf:run:cancel-requested:";
pub const WORKER_HEALTH_KEY_PREFIX: &str = "kf:health:worker";
pub const REAPER_HEALTH_KEY_PREFIX: &str = "kf:health:reaper";
pub const SWEEPER_LOCK_KEY: &str = "kf:sweeper:lock";
pub const LLM_BREAKER_KEY_PREFIX: &str = "kf:llm-breaker";
pub const RUN_QUEUE_HIGH: &str = "runs-high";
pub const RUN_QUEUE_DEFAULT: &str = "runs-default";
pub const RUN_QUEUE_LOW: &str = "runs-low";
pub const RUN_CANCEL_CHANNEL_PATTERN: &str = "run:<flowRunId>:cancel";
pub const RUN_EVENTS_DLQ_STREAM_KEY: &str = "kf:run-events:dlq";
pub const RUN_TERMINAL_EMITTED_KEY_PREFIX: &str = "kf:run-terminal-emitted:";
/// Redis pub/sub channel used by `svc` and workers to wake idle workers (`{tier}` payload).
/// Kept separate from `WIRE_REDIS_KEYS` (13 entries pinned by `wire_golden.rs`).
pub const RUN_WAKE_CHANNEL: &str = "kf:run-wake";

pub const WIRE_REDIS_KEYS: &[(&str, &str, Option<&str>)] = &[
    (
        "RUN_EVENTS_STREAM_KEY",
        RUN_EVENTS_STREAM_KEY,
        Some("RUN_EVENTS_STREAM_KEY"),
    ),
    ("RUN_EVENTS_CHANNEL_PREFIX", RUN_EVENTS_CHANNEL_PREFIX, None),
    (
        "RUN_CANCEL_REQUEST_KEY_PREFIX",
        RUN_CANCEL_REQUEST_KEY_PREFIX,
        Some("KF_RUN_CANCEL_REQUEST_KEY_PREFIX"),
    ),
    (
        "WORKER_HEALTH_KEY_PREFIX",
        WORKER_HEALTH_KEY_PREFIX,
        Some("WORKER_HEALTH_KEY_PREFIX"),
    ),
    (
        "REAPER_HEALTH_KEY_PREFIX",
        REAPER_HEALTH_KEY_PREFIX,
        Some("REAPER_HEALTH_KEY_PREFIX"),
    ),
    ("SWEEPER_LOCK_KEY", SWEEPER_LOCK_KEY, Some("SWEEPER_LOCK_KEY")),
    (
        "LLM_BREAKER_KEY_PREFIX",
        LLM_BREAKER_KEY_PREFIX,
        Some("LLM_BREAKER_KEY_PREFIX"),
    ),
    ("RUN_QUEUE_HIGH", RUN_QUEUE_HIGH, None),
    ("RUN_QUEUE_DEFAULT", RUN_QUEUE_DEFAULT, None),
    ("RUN_QUEUE_LOW", RUN_QUEUE_LOW, None),
    ("RUN_CANCEL_CHANNEL_PATTERN", RUN_CANCEL_CHANNEL_PATTERN, None),
    (
        "RUN_EVENTS_DLQ_STREAM_KEY",
        RUN_EVENTS_DLQ_STREAM_KEY,
        Some("RUN_EVENTS_DLQ_STREAM_KEY"),
    ),
    (
        "RUN_TERMINAL_EMITTED_KEY_PREFIX",
        RUN_TERMINAL_EMITTED_KEY_PREFIX,
        None,
    ),
];

/// Build the per-run Redis pub/sub cancel channel (`run:<flowRunId>:cancel`).
pub fn run_cancel_channel(flow_run_id: &str) -> String {
    format!("run:{flow_run_id}:cancel")
}

/// Resolve a canonical Redis key name using the provided env lookup function.
pub fn resolve_redis_key<'a>(
    name: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<String, &'static str> {
    for &(k, default_val, env_var) in WIRE_REDIS_KEYS {
        if k == name {
            if let Some(ev) = env_var
                && let Some(val) = lookup(ev)
            {
                return Ok(val);
            }
            return Ok(default_val.to_string());
        }
    }
    Err("unknown wire Redis key name")
}
