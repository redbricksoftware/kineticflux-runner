use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::components::data_mapper_full::run_data_mapper_raw_async;
use crate::components::http_request;
use crate::components::declarative::{run_declarative_connector, ConnectorDescription};
use crate::components::merge::run_merge;
use crate::components::postgres::{run_postgres_query, PostgresQueryParams};
use crate::components::predicate::evaluate_predicate;
use crate::hash::{compute_vertex_config_hash, format_js_string, IncomingEdgeRef};
use crate::http_guard::{
    error_evidence_of_http_guard_error, error_evidence_of_http_status, guarded_fetch,
    EffectWitness, HttpGuardError, HttpGuardOptions, HttpWriteGuard,
    RecordedEffect,
};
use crate::joins::{analyze_joins, JoinEdge, JoinStep};
use crate::loop_body::{LoopPair, ScopeGraph};
use crate::memory_budget::{MemoryBudget, MemoryLease};
use crate::raw_json::{JsonKind, RawJson, DEFAULT_MAX_DEPTH};
use crate::redact::{redact_secrets, CompiledSecrets, SecretTexts};
use crate::telemetry;

pub const AUDIT_MAX_BYTES: usize = 1_000_000;

/// Truncation marker matching `runner/src/engine/auditValue.ts`.
pub fn too_large_for_audit_str(bytes_label: &str) -> serde_json::Value {
    serde_json::json!({
        "truncated": true,
        "note": format!("Too large to keep for the run history ({bytes_label} bytes).")
    })
}

/// Lower-bound JSON byte check matching `isJsonLongerThan` in `runner/src/engine/auditValue.ts`.
fn is_json_longer_than(value: &serde_json::Value, most: usize) -> bool {
    let mut bytes: usize = 0;
    fn count(item: &serde_json::Value, bytes: &mut usize, most: usize) {
        if *bytes > most {
            return;
        }
        match item {
            serde_json::Value::String(s) => *bytes = bytes.saturating_add(s.len() + 2),
            serde_json::Value::Array(arr) => {
                *bytes = bytes.saturating_add(1);
                for one in arr {
                    *bytes = bytes.saturating_add(1);
                    count(one, bytes, most);
                    if *bytes > most {
                        break;
                    }
                }
            }
            serde_json::Value::Object(map) => {
                *bytes = bytes.saturating_add(2);
                for (name, one) in map {
                    *bytes = bytes.saturating_add(name.len() + 3);
                    count(one, bytes, most);
                    if *bytes > most {
                        break;
                    }
                }
            }
            _ => *bytes = bytes.saturating_add(1),
        }
    }
    count(value, &mut bytes, most);
    bytes > most
}

/// Truncates oversized top-level entries and redacts secrets on string leaves,
/// matching `redactAuditPayload` in `runner/src/engine/executor.ts`.
fn prepare_audit_payload(
    payload: serde_json::Value,
    secrets: &CompiledSecrets,
) -> serde_json::Value {
    let limit_label = format!("more than {AUDIT_MAX_BYTES}");
    let kept = match payload {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_json_longer_than(&v, AUDIT_MAX_BYTES) {
                    out.insert(k, too_large_for_audit_str(&limit_label));
                } else {
                    out.insert(k, v);
                }
            }
            serde_json::Value::Object(out)
        }
        other => other,
    };
    secrets.redact_audit_value(kept)
}

/// Rough JSON byte estimate for memory-budget admission of retained audit inputs.
fn estimate_json_bytes(value: &serde_json::Value) -> usize {
    let mut stack = vec![value];
    let mut bytes = 0usize;
    while let Some(cur) = stack.pop() {
        match cur {
            serde_json::Value::String(s) => bytes = bytes.saturating_add(s.len() + 2),
            serde_json::Value::Array(arr) => {
                bytes = bytes.saturating_add(2);
                for v in arr {
                    stack.push(v);
                }
            }
            serde_json::Value::Object(map) => {
                bytes = bytes.saturating_add(2);
                for (k, v) in map {
                    bytes = bytes.saturating_add(k.len() + 3);
                    stack.push(v);
                }
            }
            _ => bytes = bytes.saturating_add(8),
        }
    }
    bytes
}
use crate::repeat_safety::{
    is_refusal_status, is_vertex_retry_eligible, repeat_safety_of_http_request, repeat_safety_of_sql,
    RepeatSafety, MAY_HAVE_CHANGED_NOTICE, NOT_REPEATED_NOTICE,
};
use crate::template::{
    collect_template_refs, resolve_template, InputKind, LoopFrameRef, ResolverContext,
};

pub const BRANCH_NOT_TAKEN_SENTINEL: &str = r#"{"__kfBranchNotTaken":true}"#;
pub const ERROR_OUTPUT_HANDLE: &str = "__error__";
pub const MASKED_SEED_KEY: &str = "__masked";
pub const RAN_IN_ITEMS_KEY: &str = "__ranInItems";
pub const MAX_LOOP_NESTING_DEPTH: usize = 8;
pub const DEFAULT_MAX_LOOP_ITEMS: usize = 10_000;
pub const DEFAULT_MAX_VERTEX_TIMEOUT_MS: u64 = 600_000; // 10 minutes

/// Resolve `RUNNER_MAX_VERTEX_TIMEOUT_MS` matching `runner/src/engine/executor.ts:76-92`.
pub fn resolve_max_vertex_timeout_ms() -> u64 {
    let Ok(raw) = std::env::var("RUNNER_MAX_VERTEX_TIMEOUT_MS") else {
        return DEFAULT_MAX_VERTEX_TIMEOUT_MS;
    };
    let Ok(parsed) = raw.trim().parse::<f64>() else {
        return DEFAULT_MAX_VERTEX_TIMEOUT_MS;
    };
    if parsed.is_finite() && parsed > 0.0 {
        (parsed.trunc() as u64).max(1)
    } else {
        DEFAULT_MAX_VERTEX_TIMEOUT_MS
    }
}

/// Resolve `RUNNER_MAX_LOOP_ITEMS` matching `runner/src/engine/loop-executor.ts:183-195`.
/// Truncates BEFORE checking positivity so `0 < x < 1` (e.g. `0.5`) falls back to the default.
pub fn resolve_max_loop_items() -> usize {
    let Ok(raw) = std::env::var("RUNNER_MAX_LOOP_ITEMS") else {
        return DEFAULT_MAX_LOOP_ITEMS;
    };
    let Ok(raw_num) = raw.trim().parse::<f64>() else {
        return DEFAULT_MAX_LOOP_ITEMS;
    };
    if !raw_num.is_finite() {
        return DEFAULT_MAX_LOOP_ITEMS;
    }
    let truncated = raw_num.trunc();
    if truncated > 0.0 {
        truncated as usize
    } else {
        DEFAULT_MAX_LOOP_ITEMS
    }
}

/// Exact components carrying `static override deadlineExempt = true` in Node `runner/src`.
fn is_deadline_exempt(component_id: &str) -> bool {
    matches!(component_id, "core.loop" | "core.delay" | "core.api-poller")
}

pub const DEFAULT_DATA_MAPPER_MAX_RECORDS: usize = 10_000;

/// Resolve `DATA_MAPPER_MAX_RECORDS` (explicit option -> env var -> default `10_000`).
pub fn resolve_data_mapper_max_records(explicit: Option<usize>) -> usize {
    if let Some(n) = explicit {
        if n > 0 {
            return n;
        }
    }
    if let Ok(raw) = std::env::var("DATA_MAPPER_MAX_RECORDS") {
        if let Ok(n) = raw.trim().parse::<usize>() {
            if n > 0 {
                return n;
            }
        }
    }
    DEFAULT_DATA_MAPPER_MAX_RECORDS
}

/// Resolve `RUN_KEPT_RESULTS_MAX_MB` (explicit option -> env var -> container-matched default:
/// `64 MB` in <=1 GB, `112 MB` in <=2 GB, `203 MB` in <=4 GB, scaled proportionally above).
pub fn resolve_run_kept_results_max_mb(explicit: Option<usize>) -> usize {
    if let Some(mb) = explicit {
        if mb > 0 {
            return mb;
        }
    }
    if let Ok(raw) = std::env::var("RUN_KEPT_RESULTS_MAX_MB") {
        if let Ok(mb) = raw.trim().parse::<usize>() {
            if mb > 0 {
                return mb;
            }
        }
    }
    if let Some(cg_bytes) = crate::memory_budget::read_cgroup_memory_limit() {
        let cg_mb = cg_bytes / (1024 * 1024);
        if cg_mb <= 1024 {
            return 64;
        } else if cg_mb <= 2048 {
            return 112;
        } else if cg_mb <= 4096 {
            return 203;
        } else {
            return (cg_mb * 45 / 100 / 8).max(203);
        }
    }
    203
}

#[derive(Debug)]
struct KeptResultsRun {
    limit_mb: usize,
    limit_bytes: usize,
    used_bytes: usize,
}

#[derive(Debug)]
struct KeptResultsPartInner {
    run: Arc<Mutex<KeptResultsRun>>,
    parent: Option<KeptResultsPart>,
    used_bytes: usize,
    counted_ptrs: HashSet<usize>,
    closed: bool,
}

/// Hierarchical per-run kept-result byte tracker matching Node's `KeptResults` (`kept-results.ts`):
/// child scopes / loop item budgets charge the shared run ceiling and release bytes on `close()`.
#[derive(Debug, Clone)]
pub struct KeptResultsPart {
    inner: Arc<Mutex<KeptResultsPartInner>>,
}

struct KeptCloseGuard(KeptResultsPart);

impl Drop for KeptCloseGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl KeptResultsPart {
    pub fn new_run(limit_mb: usize) -> Self {
        let run = Arc::new(Mutex::new(KeptResultsRun {
            limit_mb,
            limit_bytes: limit_mb.saturating_mul(1024 * 1024),
            used_bytes: 0,
        }));
        Self {
            inner: Arc::new(Mutex::new(KeptResultsPartInner {
                run,
                parent: None,
                used_bytes: 0,
                counted_ptrs: HashSet::new(),
                closed: false,
            })),
        }
    }

    pub fn part(&self) -> Self {
        let run = Arc::clone(&self.inner.lock().expect("kept inner lock").run);
        Self {
            inner: Arc::new(Mutex::new(KeptResultsPartInner {
                run,
                parent: Some(self.clone()),
                used_bytes: 0,
                counted_ptrs: HashSet::new(),
                closed: false,
            })),
        }
    }

    fn has_ptr(&self, ptr: usize) -> bool {
        let (found, parent) = {
            let g = self.inner.lock().expect("kept inner lock");
            (g.counted_ptrs.contains(&ptr), g.parent.clone())
        };
        if found {
            true
        } else if let Some(p) = parent {
            p.has_ptr(ptr)
        } else {
            false
        }
    }

    fn make_limit_err(limit_mb: usize, vertex_id: &str) -> NodeError {
        let msg = format!(
            "The results of this run take more than {} MB of memory, the limit for one run (RUN_KEPT_RESULTS_MAX_MB). Step '{}' has done its work, but its result cannot be kept. Load less at a time, for example in pages or with fewer fields.",
            limit_mb, vertex_id
        );
        NodeError {
            error_type: "EngineError",
            code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED"),
            message: msg.clone(),
            retryable: false,
            repeat_unsafe: true,
            user_message: Some(msg),
            cancelled: false,
            error_kind: None,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence::default(),
        }
    }

    fn try_add_items<'a>(
        &self,
        vertex_id: &str,
        items: impl Iterator<Item = &'a RawJson>,
    ) -> Result<(), NodeError> {
        let parent = self.inner.lock().expect("kept inner lock").parent.clone();
        let mut add = 0usize;
        let mut local_ptrs: Vec<usize> = Vec::new();
        // Check parent pointers before locking self -> run so lock order is strictly child -> run.
        let mut raw_entries: Vec<(usize, usize)> = Vec::new();
        for raw in items {
            let ptr = raw.backing_ptr();
            let already_in_parent = parent.as_ref().is_some_and(|p| p.has_ptr(ptr));
            raw_entries.push((ptr, if already_in_parent { 0 } else { raw.backing_len() }));
        }
        let mut g = self.inner.lock().expect("kept inner lock");
        let mut run = g.run.lock().expect("kept run lock");
        for (ptr, len) in raw_entries {
            add = add.saturating_add(64);
            if len > 0 && !g.counted_ptrs.contains(&ptr) && !local_ptrs.contains(&ptr) {
                add = add.saturating_add(len);
                local_ptrs.push(ptr);
            }
            if run.used_bytes.saturating_add(add) > run.limit_bytes {
                return Err(Self::make_limit_err(run.limit_mb, vertex_id));
            }
        }
        run.used_bytes = run.used_bytes.saturating_add(add);
        let run_used_drop = run;
        drop(run_used_drop);
        g.used_bytes = g.used_bytes.saturating_add(add);
        for p in local_ptrs {
            g.counted_ptrs.insert(p);
        }
        Ok(())
    }

    fn try_add(&self, vertex_id: &str, out_map: &BTreeMap<String, RawJson>) -> Result<(), NodeError> {
        self.try_add_items(vertex_id, out_map.values())
    }

    fn try_add_raw(&self, vertex_id: &str, raw: &RawJson) -> Result<(), NodeError> {
        self.try_add_items(vertex_id, std::iter::once(raw))
    }

    pub fn close(&self) {
        let mut g = self.inner.lock().expect("kept inner lock");
        if g.closed {
            return;
        }
        g.closed = true;
        let released = g.used_bytes;
        g.used_bytes = 0;
        g.counted_ptrs.clear();
        let mut run = g.run.lock().expect("kept run lock");
        run.used_bytes = run.used_bytes.saturating_sub(released);
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RunSnapshot {
    #[serde(rename = "runId")]
    pub run_id: String,
    #[serde(rename = "organizationId", default)]
    pub organization_id: Option<String>,
    pub nodes: Vec<SnapshotNode>,
    pub edges: Vec<SnapshotEdge>,
    #[serde(default)]
    pub inputs: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub creds: HashMap<String, HashMap<String, String>>,
    #[serde(rename = "seedOutputs", default)]
    pub seed_outputs: HashMap<String, serde_json::Value>,
    #[serde(rename = "seedSourceRunId", default)]
    pub seed_source_run_id: Option<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(rename = "secretOutputs", default)]
    pub secret_outputs: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SnapshotNode {
    pub id: String,
    #[serde(rename = "componentId")]
    pub component_id: String,
    #[serde(rename = "componentVersion", default = "default_version")]
    pub component_version: serde_json::Value,
    #[serde(default)]
    pub data: serde_json::Value,
}

fn default_version() -> serde_json::Value {
    serde_json::Value::from(1)
}

#[derive(Debug, Clone, Deserialize)]
pub struct SnapshotEdge {
    pub source: String,
    #[serde(rename = "sourceHandle")]
    pub source_handle: String,
    pub target: String,
    #[serde(rename = "targetHandle")]
    pub target_handle: String,
    #[serde(default)]
    pub kind: Option<String>,
}

impl SnapshotEdge {
    pub fn is_error_edge(&self) -> bool {
        self.kind.as_deref() == Some("ERROR") || self.source_handle == ERROR_OUTPUT_HANDLE
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OutputSummary {
    pub keys: Vec<String>,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(rename = "runId")]
    pub run_id: String,
    #[serde(rename = "vertexId", skip_serializing_if = "Option::is_none")]
    pub vertex_id: Option<String>,
    pub ts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(rename = "reusedFromRunId", skip_serializing_if = "Option::is_none")]
    pub reused_from_run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorSummary>,
    #[serde(rename = "loopVertexId", skip_serializing_if = "Option::is_none")]
    pub loop_vertex_id: Option<String>,
    #[serde(rename = "iterationIndex", skip_serializing_if = "Option::is_none")]
    pub iteration_index: Option<usize>,
    #[serde(rename = "iterationTotal", skip_serializing_if = "Option::is_none")]
    pub iteration_total: Option<usize>,
    #[serde(rename = "loopIterationPath", skip_serializing_if = "Option::is_none")]
    pub loop_iteration_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<usize>,
    #[serde(rename = "maxTries", skip_serializing_if = "Option::is_none")]
    pub max_tries: Option<usize>,
    #[serde(rename = "outputSummary", skip_serializing_if = "Option::is_none")]
    pub output_summary: Option<OutputSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Vec<crate::models::BillableModelUsage>>,
    #[serde(rename = "droppedUsage", skip_serializing_if = "Option::is_none")]
    pub dropped_usage: Option<Vec<crate::components::r2c_steps::DroppedLlmUsageWire>>,
    pub category: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorSummary {
    #[serde(rename = "errorType")]
    pub error_type: String,
    pub code: Option<String>,
    pub message: String,
    pub retryable: bool,
    #[serde(rename = "userMessage")]
    pub user_message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VertexFailure {
    pub vertex_id: String,
    pub component_type: String,
    pub error_type: String,
    pub code: Option<String>,
    pub message: String,
    pub retryable: bool,
    pub user_message: Option<String>,
    pub handled: bool,
    pub retry_after_ms: Option<u64>,
}

pub struct RunResult {
    pub status: String,
    pub events: Vec<RunEvent>,
    pub event_count: usize,
    /// Raw JSON outputs per vertex handle — NO `serde_json::Value` for whole replies!
    pub outputs: BTreeMap<String, BTreeMap<String, RawJson>>,
    pub hashes: BTreeMap<String, String>,
    pub effects: Vec<RecordedEffect>,
    pub recorded_artifacts: Vec<crate::components::r2a_steps::RecordedArtifact>,
    pub billing_usage: Vec<crate::models::BillableModelUsage>,
    pub content_blocks: Vec<serde_json::Value>,
    pub step_logs: Vec<crate::components::r2c_steps::R2cStepLog>,
    pub error: Option<String>,
    pub failures: Vec<VertexFailure>,
    pub unsafe_steps: HashSet<String>,
    pub changing_steps: HashSet<String>,
    pub masked_seeds: HashSet<String>,
    /// Insertion-ordered list of vertex IDs whose persisted output was reduced/masked,
    /// matching Node's `ReadonlySet<string>` iteration order (`executor.ts::reducedOutputs`).
    pub reduced_outputs: Vec<String>,
    pub halt_vertex_id: Option<String>,
    pub taken_over: bool,
    pub is_event_declined: bool,
}

/// Test-only endpoint overrides for running parity tests against local mock servers
/// without weakening `allow_private_ips`. Never exposed or set by `kf-worker`.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct TestEndpointOverrides {
    pub sendgrid_base_url: Option<String>,
    pub twilio_base_url: Option<String>,
    pub aws_sns_endpoint: Option<String>,
    pub discord_base_url: Option<String>,
    /// Literal `(ip, port)` TCP target override for SMTP tests (keeps real port/SNI checks).
    pub smtp_connect_override: Option<(std::net::IpAddr, u16)>,
    /// Origin rewrites (`"https://parity.example"` -> `"http://127.0.0.1:<port>"`) for HTTP steps.
    pub http_origin_rewrites: HashMap<String, String>,
}

pub struct EngineOptions {
    pub max_json_depth: usize,
    pub max_response_bytes: usize,
    pub allow_insecure_http: bool,
    pub allow_private_ips: bool,
    /// For one check of data against a JSON schema. Else the setting of the process counts.
    pub schema_validate_timeout_ms: Option<u64>,
    /// This run is on an agent in the customer's own network, so a server that the customer chose can only harm the customer.
    pub on_customer_agent: bool,
    pub extra_ca_cert_der: Option<Vec<u8>>,
    pub body_stall_timeout: Option<Duration>,
    pub collect_events: bool,
    pub clock: Arc<dyn Fn() -> String + Send + Sync>,
    pub connector_descs: HashMap<String, ConnectorDescription>,
    /// Run-level cooperative cancellation receiver.
    pub cancel_rx: Option<watch::Receiver<bool>>,
    /// Run-level wall-clock timeout in milliseconds (ends run as CANCELLED).
    pub run_timeout_ms: Option<u64>,
    /// Per-step wall-clock timeout in milliseconds (fails step as ENGINE_VERTEX_TIMEOUT).
    pub step_timeout_ms: Option<u64>,
    /// Execute independent DAG branches concurrently (default false matches TS Executor event order).
    pub parallel_branches: bool,
    /// Optional process-wide memory budget coordinating admission and live heap growth.
    pub memory_budget: Option<Arc<MemoryBudget>>,
    /// Optional organization ID for org-scoped HTTP keep-alive pooling (when snapshot lacks one).
    pub org_id: Option<String>,
    /// Optional flow ID for conversation memory (`kineticflux.memory`).
    pub flow_id: Option<String>,
    /// Optional chat session ID for conversation memory (`kineticflux.memory`).
    pub session_id: Option<String>,
    /// Optional override for `DATA_MAPPER_MAX_RECORDS` (default env var or `10_000`).
    pub data_mapper_max_records: Option<usize>,
    /// Optional override for `RUN_KEPT_RESULTS_MAX_MB` (default env var or container-matched MB).
    pub run_kept_results_max_mb: Option<usize>,
    /// Optional live event callback fired synchronously as each `RunEvent` is emitted.
    pub event_callback: Option<Arc<dyn Fn(&RunEvent) + Send + Sync>>,
    /// Optional artifact store backend used by `kineticflux.record_artifact`.
    pub artifact_store: Option<Arc<dyn crate::components::r2a_steps::ArtifactStore>>,
    /// Optional write guard awaited before any outgoing write leaves the process.
    pub write_guard: Option<Arc<dyn crate::runtime_services::WriteGuard>>,
    /// Optional lazy connector credential resolver backed by `svc`.
    pub credential_resolver: Option<Arc<dyn crate::runtime_services::CredentialResolver>>,
    /// Optional capability-tier LLM model resolver backed by `svc`.
    pub tier_model_resolver: Option<Arc<dyn crate::runtime_services::TierModelResolver>>,
    pub circuit_breaker: Option<Arc<dyn crate::models::CircuitBreaker>>,
    /// Optional per-model-call budget checker backed by `svc`.
    pub budget_checker: Option<Arc<dyn crate::runtime_services::BudgetChecker>>,
    /// Optional live callback receiving Node-shaped `vertex-content-block` JSON events.
    pub content_block_callback: Option<Arc<dyn Fn(&serde_json::Value) + Send + Sync>>,
    /// Optional live callback receiving Node-shaped `log` / `log_truncated` JSON events.
    pub log_stream_callback: Option<Arc<dyn Fn(&serde_json::Value) + Send + Sync>>,
    /// Optional live callback receiving structured `ctx.emit` vertex logs `(vertex_id, level, message, details)`.
    pub vertex_log_callback: Option<Arc<dyn Fn(&str, &str, &str, Option<&serde_json::Value>) + Send + Sync>>,
    /// Optional conversation memory store backed by `svc`.
    pub conversation_store: Option<Arc<dyn crate::runtime_services::ConversationStore>>,
    /// Optional best-effort vertex payload audit sink backed by `svc`.
    pub vertex_payload_sink: Option<Arc<dyn crate::runtime_services::VertexPayloadSink>>,
    /// Optional per-vendor Redis rate limiter.
    pub rate_limiter: Option<Arc<dyn crate::runtime_services::RateLimitChecker>>,
    /// Per-run resolved secret values keyed by `secretRefId` (only for declared manifest secret inputs).
    pub secret_values_by_ref_id: HashMap<String, String>,
    /// Declared `SECRET` / `SECRET_FILE` input names per `componentId`.
    pub secret_inputs_by_component: HashMap<String, Vec<String>>,
    /// Optional actor user ID passed to `generic.manual_trigger` (`ctx.actorUserId`).
    pub actor_user_id: Option<String>,
    /// Optional trigger `acceptsEvent` filters keyed by `componentId`.
    pub trigger_event_filters: HashMap<String, crate::components::triggers::EventFilterFn>,
    /// Optional LLM client used by `core.data-mapper` AI mode / LLM dynamic fields (and R2c).
    /// Optional shared run-scoped secret set (e.g. from `WorkerLogger`) so the engine and
    /// worker share one secret list and skip double-redaction of vertex payloads.
    pub run_secrets: Option<Arc<Mutex<SecretTexts>>>,
    /// Optional shared root `EffectScope` so the worker can read `unsafe_steps()` and
    /// `changing_steps()` even if `execute_run` is aborted after `abort_grace_ms` (Job 31.4).
    pub effect_scope: Option<Arc<crate::repeat_safety::EffectScope>>,
    /// Optional shared live outer-scope outputs map so finished step outputs survive when
    /// the worker aborts a stopped run after `abort_grace_ms`.
    pub live_outputs: Option<Arc<Mutex<BTreeMap<String, BTreeMap<String, RawJson>>>>>,
    /// Test-only endpoint overrides (always `None` in production / `kf-worker`).
    #[doc(hidden)]
    pub test_endpoint_overrides: Option<TestEndpointOverrides>,
    /// Test-only origin rewrites (`"https://api.example"` -> `"http://127.0.0.1:<port>"`).
    /// Never populated from worker config or environment variables.
    #[doc(hidden)]
    pub test_origin_rewrites: HashMap<String, String>,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            max_json_depth: DEFAULT_MAX_DEPTH,
            max_response_bytes: 50 * 1024 * 1024,
            allow_insecure_http: false,
            allow_private_ips: false,
            schema_validate_timeout_ms: None,
            on_customer_agent: false,
            extra_ca_cert_der: None,
            body_stall_timeout: Some(Duration::from_secs(10)),
            collect_events: true,
            clock: Arc::new(|| chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            connector_descs: HashMap::new(),
            cancel_rx: None,
            run_timeout_ms: None,
            step_timeout_ms: None,
            parallel_branches: false,
            memory_budget: None,
            org_id: None,
            flow_id: None,
            session_id: None,
            data_mapper_max_records: None,
            run_kept_results_max_mb: None,
            event_callback: None,
            artifact_store: None,
            write_guard: None,
            credential_resolver: None,
            tier_model_resolver: None,
            circuit_breaker: None,
            budget_checker: None,
            content_block_callback: None,
            log_stream_callback: None,
            vertex_log_callback: None,
            conversation_store: None,
            vertex_payload_sink: None,
            rate_limiter: None,
            secret_values_by_ref_id: HashMap::new(),
            secret_inputs_by_component: HashMap::new(),
            actor_user_id: None,
            trigger_event_filters: HashMap::new(),
            run_secrets: None,
            effect_scope: None,
            live_outputs: None,
            test_endpoint_overrides: None,
            test_origin_rewrites: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct NodeError {
    error_type: &'static str,
    code: std::borrow::Cow<'static, str>,
    message: String,
    retryable: bool,
    repeat_unsafe: bool,
    user_message: Option<String>,
    cancelled: bool,
    error_kind: Option<&'static str>,
    retry_after_ms: Option<u64>,
    taken_over: bool,
    /// Structured repeat-safety evidence set at the failure site (R1d.5).
    /// Never derived by string-matching `message`.
    evidence: crate::repeat_safety::ErrorEvidence,
}

fn engine_error_type(retryable: bool, repeat_unsafe: bool) -> &'static str {
    if !repeat_unsafe && retryable {
        "RetryableEngineError"
    } else {
        "EngineError"
    }
}

/// Port of `truncate(s, n)` in `http-request.errors.ts` (counts UTF-16 code units, matching JS `s.length`).
fn truncate_utf16_ellipsis(s: &str, max_units: usize) -> String {
    let mut units = 0usize;
    for (byte_idx, ch) in s.char_indices() {
        let len = ch.len_utf16();
        if units + len > max_units {
            return format!("{}…(truncated)", &s[..byte_idx]);
        }
        units += len;
    }
    s.to_string()
}

impl From<crate::components::r2c_steps::R2cStepError> for NodeError {
    fn from(e: crate::components::r2c_steps::R2cStepError) -> Self {
        Self {
            error_type: e.error_type,
            code: e.code,
            message: e.message,
            retryable: e.retryable,
            repeat_unsafe: false,
            user_message: e.user_message,
            cancelled: e.cancelled,
            error_kind: None,
            retry_after_ms: e.retry_after_ms,
            taken_over: e.taken_over,
            evidence: e.evidence,
        }
    }
}

impl From<crate::runtime_services::CredentialError> for NodeError {
    fn from(e: crate::runtime_services::CredentialError) -> Self {
        Self {
            error_type: engine_error_type(e.may_pass, false),
            retryable: e.may_pass,
            user_message: e.user_message(),
            evidence: e.evidence(),
            ..Self::plain(e.message)
        }
    }
}

impl NodeError {
    fn plain(msg: impl Into<String>) -> Self {
        Self {
            error_type: "EngineError",
            code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED"),
            message: msg.into(),
            retryable: false,
            repeat_unsafe: false,
            user_message: None,
            cancelled: false,
            error_kind: None,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence::default(),
        }
    }
    fn pre_send(msg: impl Into<String>) -> Self {
        Self {
            error_type: "EngineError",
            code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED"),
            message: msg.into(),
            retryable: false,
            repeat_unsafe: false,
            user_message: None,
            cancelled: false,
            error_kind: None,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence {
                proven_not_applied: true,
                is_not_sent_connect: true,
                ..Default::default()
            },
        }
    }
    fn taken_over() -> Self {
        Self {
            error_type: "EngineError",
            code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED"),
            message: "another worker has taken over this run".to_string(),
            retryable: false,
            repeat_unsafe: false,
            user_message: None,
            cancelled: false,
            error_kind: None,
            retry_after_ms: None,
            taken_over: true,
            evidence: crate::repeat_safety::ErrorEvidence {
                proven_not_applied: true,
                ..Default::default()
            },
        }
    }
    fn cancelled() -> Self {
        Self {
            error_type: "AbortError",
            code: std::borrow::Cow::Borrowed("CANCELLED"),
            message: "Run cancelled".to_string(),
            retryable: false,
            repeat_unsafe: false,
            user_message: None,
            cancelled: true,
            error_kind: None,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence::default(),
        }
    }
    fn timeout(msg: impl Into<String>, repeat_unsafe: bool) -> Self {
        let m = msg.into();
        let user_message = if repeat_unsafe {
            Some(format!("{m}. {NOT_REPEATED_NOTICE}"))
        } else {
            None
        };
        Self {
            error_type: "EngineDeadlineError",
            code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_TIMEOUT"),
            message: m,
            retryable: !repeat_unsafe,
            repeat_unsafe,
            user_message,
            cancelled: false,
            error_kind: None,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence {
                is_transient_transport: true,
                is_lost_answer: true,
                is_repeat_unsafe_mark: repeat_unsafe,
                ..Default::default()
            },
        }
    }
    fn validation(msg: impl Into<String>) -> Self {
        Self {
            error_type: "EngineValidationError",
            code: std::borrow::Cow::Borrowed("ENGINE_VALIDATION_FAILED"),
            message: msg.into(),
            retryable: false,
            repeat_unsafe: false,
            user_message: None,
            cancelled: false,
            error_kind: None,
            retry_after_ms: None,
            taken_over: false,
            evidence: crate::repeat_safety::ErrorEvidence {
                proven_not_applied: true,
                input_refused: true,
                ..Default::default()
            },
        }
    }
}

impl From<String> for NodeError {
    fn from(s: String) -> Self {
        Self::plain(s)
    }
}

struct EventSink {
    events: Vec<RunEvent>,
    count: usize,
    collect: bool,
    closed: bool,
    est_bytes: usize,
    lease: Option<MemoryLease>,
    on_event: Option<Arc<dyn Fn(&RunEvent) + Send + Sync>>,
}

impl EventSink {
    fn new_with_callback(collect: bool, on_event: Option<Arc<dyn Fn(&RunEvent) + Send + Sync>>) -> Self {
        Self { events: Vec::new(), count: 0, collect, closed: false, est_bytes: 0, lease: None, on_event }
    }
    fn new_with_budget(
        collect: bool,
        budget: Option<&Arc<MemoryBudget>>,
        run_id: u64,
        on_event: Option<Arc<dyn Fn(&RunEvent) + Send + Sync>>,
    ) -> Self {
        let lease = if collect {
            budget.map(|b| MemoryLease::empty(Arc::clone(b), run_id))
        } else {
            None
        };
        Self { events: Vec::new(), count: 0, collect, closed: false, est_bytes: 0, lease, on_event }
    }
    fn push(&mut self, ev: RunEvent) {
        if self.closed {
            return;
        }
        self.count += 1;
        if let Some(ref cb) = self.on_event {
            cb(&ev);
        }
        if self.collect {
            if let Some(ref mut l) = self.lease {
                let extra = 256 + ev.error.as_ref().map(|e| e.message.len()).unwrap_or(0);
                self.est_bytes = self.est_bytes.saturating_add(extra);
                if self.est_bytes >= l.bytes().saturating_add(16 * 1024) {
                    let _ = l.resize(self.est_bytes);
                }
            }
            self.events.push(ev);
        }
    }
    fn push_without_callback(&mut self, ev: RunEvent) {
        if self.closed {
            return;
        }
        self.count += 1;
        if self.collect {
            if let Some(ref mut l) = self.lease {
                let extra = 256 + ev.error.as_ref().map(|e| e.message.len()).unwrap_or(0);
                self.est_bytes = self.est_bytes.saturating_add(extra);
                if self.est_bytes >= l.bytes().saturating_add(16 * 1024) {
                    let _ = l.resize(self.est_bytes);
                }
            }
            self.events.push(ev);
        }
    }
    fn extend(&mut self, other: EventSink) {
        if self.closed {
            return;
        }
        self.count += other.count;
        if self.collect {
            if let Some(ref mut l) = self.lease {
                self.est_bytes = self.est_bytes.saturating_add(other.est_bytes);
                let _ = l.resize(self.est_bytes);
            }
            self.events.extend(other.events);
        }
    }
    fn close(&mut self) {
        self.closed = true;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VertexStatus {
    Built,
    Failed,
    FailedHandled,
    Cancelled,
    Skipped,
}

#[derive(Debug, Clone)]
struct LoopFrame {
    loop_vertex_id: String,
    iteration_index: usize,
    iteration_total: usize,
    loop_iteration_path: String,
    tpl_frame: LoopFrameRef,
}

#[derive(Debug, Clone, Copy)]
struct VertexErrorPolicy {
    retry_on_fail: bool,
    max_tries: usize,
    wait_between_tries_ms: u64,
    continue_on_error: bool,
}

fn parse_error_policy(data: &serde_json::Value) -> VertexErrorPolicy {
    let default = VertexErrorPolicy {
        retry_on_fail: false,
        max_tries: 3,
        wait_between_tries_ms: 1000,
        continue_on_error: false,
    };
    let Some(obj) = data.get("errorPolicy").and_then(|v| v.as_object()) else {
        return default;
    };
    let clamp = |key: &str, lo: i64, hi: i64, dflt: i64| -> i64 {
        match obj.get(key).and_then(|v| v.as_f64()) {
            Some(f) if f.is_finite() => (f.trunc() as i64).clamp(lo, hi),
            _ => dflt,
        }
    };
    VertexErrorPolicy {
        retry_on_fail: obj.get("retryOnFail").and_then(|v| v.as_bool()) == Some(true),
        max_tries: clamp("maxTries", 2, 5, 3) as usize,
        wait_between_tries_ms: clamp("waitBetweenTriesMs", 0, 5000, 1000) as u64,
        continue_on_error: obj.get("onError").and_then(|v| v.as_str()) == Some("continue"),
    }
}

pub const BUILTIN_ENGINE_VERSIONS: &[(&str, u64)] = &[
    ("kineticflux.http_request", 9),
    ("kineticflux.http_request", 10),
    ("core.data-mapper", 6),
    ("core.if-then-split", 2),
    ("core.loop", 3),
    ("core.loop-end", 2),
    ("core.database-query", 7),
    ("core.merge", 1),
    ("core.halt", 2),
    ("core.flow_return", 2),
    ("core.error-handler", 1),
    ("core.image-resize", 2),
];

/// Exact supported built-in component & version table (Job E7 — refuse BEFORE first step runs).
pub fn expected_component_version(component_id: &str) -> Option<u64> {
    match component_id {
        "kineticflux.http_request" => Some(10),
        "core.data-mapper" => Some(6),
        "core.if-then-split" => Some(2),
        "core.loop" => Some(3),
        "core.loop-end" => Some(2),
        "core.database-query" => Some(7),
        "core.merge" => Some(1),
        "core.halt" => Some(2),
        "core.flow_return" => Some(2),
        "core.error-handler" => Some(1),
        "core.image-resize" => Some(2),
        other => crate::components::core_steps::component_version(other)
            .or_else(|| crate::components::r2a_steps::component_version(other))
            .or_else(|| crate::components::r2b_steps::component_version(other))
            .or_else(|| crate::components::r2c_steps::component_version(other))
            .or_else(|| crate::components::triggers::component_version(other))
            .map(|v| v as u64)
            .or_else(|| crate::components::r2d_steps::component_version(other))
            .or_else(|| crate::connectors::registry::component_version(other)),
    }
}

/// Whether this worker supports `(component_id, version)` directly.
/// `kineticflux.http_request` supports both v9 (connection required) and v10 (connection optional).
pub fn is_supported_component_version(component_id: &str, version: u64) -> bool {
    if component_id == "kineticflux.http_request" {
        return matches!(version, 9 | 10);
    }
    expected_component_version(component_id) == Some(version)
}

/// Canonical sorted list of every built-in `(componentId, version)` this Rust engine actually implements.
pub fn supported_component_versions() -> Vec<(&'static str, u64)> {
    let mut out: Vec<(&'static str, u64)> = BUILTIN_ENGINE_VERSIONS.to_vec();
    for &(id, v) in crate::components::core_steps::all_versions() {
        out.push((id, v as u64));
    }
    for &(id, v) in crate::components::r2a_steps::all_versions() {
        out.push((id, v as u64));
    }
    for &(id, v) in crate::components::r2b_steps::all_versions() {
        out.push((id, v as u64));
    }
    for &(id, v) in crate::components::r2c_steps::all_versions() {
        out.push((id, v as u64));
    }
    for &(id, v) in crate::components::r2d_steps::all_versions() {
        out.push((id, v));
    }
    for &(id, v) in crate::components::triggers::all_generic_trigger_versions() {
        out.push((id, v as u64));
    }
    for &(id, v) in crate::connectors::registry::all_versions() {
        out.push((id, v));
    }
    out.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));
    out
}

/// Canonical sorted list of `"componentId@version"` strings for `runner_v1.register_worker`.
pub fn supported_step_specs() -> Vec<String> {
    supported_component_versions()
        .into_iter()
        .map(|(id, v)| format!("{id}@{v}"))
        .collect()
}

/// Steps excluded from the live worker registration list under Rule R1e.3
/// ("a step stands in the worker's list only when everything that its schema allows works").
/// `kineticflux.llm@9`, `kineticflux.llm-extract@2`, and `core.llm-router@3` are all live
/// following Job 6a-2 (request parity), `3410a47` (`$defs`), and Job 6b-2 (`budget-check` + `svc` delivery).
pub const GATED_PARTIAL_STEPS: &[&str] = &[];

/// Canonical live worker component list obeying Rule R1e.3.
pub fn live_worker_component_versions() -> Vec<(&'static str, u64)> {
    supported_component_versions()
        .into_iter()
        .filter(|(id, _)| !GATED_PARTIAL_STEPS.contains(id))
        .collect()
}

/// Canonical live worker `componentId@version` specs registered in `runner_v1.workers`.
pub fn live_worker_step_specs() -> Vec<String> {
    live_worker_component_versions()
        .into_iter()
        .map(|(id, v)| format!("{id}@{v}"))
        .collect()
}

#[cfg(test)]
mod supported_steps_tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn supported_steps_match_dispatch_and_exclude_unimplemented() {
        let list = supported_component_versions();
        let expected_len = 46 + crate::connectors::registry::all_versions().len();
        assert_eq!(
            list.len(),
            expected_len,
            "12 engine (incl. http_request@9 and @10) + 8 core + 7 r2a + 4 r2b + 8 r2c + 3 r2d + 4 triggers + connectors = {expected_len}"
        );
        let mut seen = HashSet::new();
        for &(id, ver) in &list {
            assert!(seen.insert((id, ver)), "duplicate componentId@ver {id}@{ver}");
            assert!(
                is_supported_component_version(id, ver),
                "unsupported entry ({id}, {ver})"
            );
        }
        let specs = supported_step_specs();
        assert!(specs.contains(&"kineticflux.agent@5".to_string()));
        assert!(specs.contains(&"kineticflux.connector_toolset@2".to_string()));
        assert!(specs.contains(&"kineticflux.http_request_tool@3".to_string()));
        assert!(specs.contains(&"kineticflux.llm@9".to_string()));
        assert!(specs.contains(&"kineticflux.llm-extract@2".to_string()));
        assert!(specs.contains(&"core.llm-router@3".to_string()));
        assert!(specs.contains(&"core.embedding@5".to_string()));
        assert!(specs.contains(&"kineticflux.memory@3".to_string()));
        assert!(specs.contains(&"core.rag@6".to_string()));
        assert!(specs.contains(&"core.speech-to-text@5".to_string()));
        assert!(specs.contains(&"core.text-to-speech@3".to_string()));
        assert!(specs.contains(&"core.image-resize@2".to_string()));
        assert!(specs.contains(&"generic.webhook_trigger@1".to_string()));
        assert!(specs.contains(&"core.data-mapper@6".to_string()));
        assert!(specs.contains(&"kineticflux.http_request@9".to_string()));
        assert!(specs.contains(&"kineticflux.http_request@10".to_string()));
    }
}

fn version_as_u64(v: &serde_json::Value) -> Option<u64> {
    match v {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn validate_snapshot_components(
    snapshot: &RunSnapshot,
    reused: &HashSet<String>,
    connector_descs: &HashMap<String, ConnectorDescription>,
) -> Result<(), String> {
    for node in &snapshot.nodes {
        if reused.contains(&node.id) {
            continue;
        }
        if connector_descs.contains_key(&node.component_id) {
            continue;
        }
        let Some(exp_ver) = expected_component_version(&node.component_id) else {
            return Err(format!(
                "ENGINE_INVALID_GRAPH: Step '{}' uses unknown component '{}' (refused before starting run)",
                node.id, node.component_id
            ));
        };
        let actual_ver = version_as_u64(&node.component_version);
        if actual_ver.is_none_or(|v| !is_supported_component_version(&node.component_id, v)) {
            return Err(format!(
                "OUTDATED_VERTEX: Step '{}' (component '{}') has version {:?}, expected version {} (refused before starting run)",
                node.id, node.component_id, node.component_version, exp_ver
            ));
        }
    }
    Ok(())
}

/// The outputs of a component that only other steps of the run may have: files, tools, and links that open a file.
pub fn secret_outputs_of(component_id: &str) -> &'static [&'static str] {
    match component_id {
        "kineticflux.llm" => &["llm"],
        "kineticflux.current_date" | "kineticflux.http_request_tool" | "kineticflux.connector_toolset" | "adp.adp_tools" | "mcp.mcp_tools" => &["tools"],
        "kineticflux.create_file" | "core.text-to-speech" | "core.file-download" | "core.image-resize" | "sftp.sftp_download" | "s3.s3_download"
        | "google.gdrive_download_file" | "azure-blob.azure_blob_download" | "gcs.gcs-get-object" | "m365.m365-get-sharepoint-file"
        | "m365.m365-download-onedrive-file" | "dropbox.dropbox_download_file" | "box.box_download_file" => &["file"],
        "s3.s3_signed_url" => &["signedUrl"],
        "azure-blob.azure_blob_signed_url" => &["url"],
        _ => &[],
    }
}

/// For `RunSnapshot::secret_outputs`.
pub fn secret_outputs_by_step(nodes: &[SnapshotNode]) -> HashMap<String, Vec<String>> {
    let of_node = |node: &SnapshotNode| secret_outputs_of(&node.component_id).iter().map(|name| name.to_string()).collect::<Vec<_>>();
    nodes.iter().map(|node| (node.id.clone(), of_node(node))).filter(|(_, names)| !names.is_empty()).collect()
}

/// What is kept of the outputs of a step when it leaves the run (`stripHandleOutputs`).
fn saved_outputs<'a>(snapshot: &RunSnapshot, vertex_id: &str, outputs: &'a BTreeMap<String, RawJson>) -> Cow<'a, BTreeMap<String, RawJson>> {
    match snapshot.secret_outputs.get(vertex_id) {
        Some(secret) if outputs.keys().any(|name| secret.contains(name)) => {
            Cow::Owned(outputs.iter().filter(|(name, _)| !secret.contains(name)).map(|(name, value)| (name.clone(), value.clone())).collect())
        }
        _ => Cow::Borrowed(outputs),
    }
}

/// Port of `savedOutputsToMakeAgain` from `runner/src/engine/saved-outputs.ts`.
fn saved_outputs_to_make_again(snapshot: &RunSnapshot) -> HashSet<String> {
    let mut again = HashSet::new();
    if snapshot.seed_outputs.is_empty() || snapshot.secret_outputs.is_empty() {
        return again;
    }
    let node_map: HashMap<&str, &SnapshotNode> = snapshot.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut running: Vec<String> = snapshot
        .nodes
        .iter()
        .filter(|n| !snapshot.seed_outputs.get(&n.id).is_some_and(|v| v.is_object()))
        .map(|n| n.id.clone())
        .collect();
    let mut idx = 0;
    while idx < running.len() {
        let id = running[idx].clone();
        idx += 1;
        let wires: Vec<&SnapshotEdge> = snapshot.edges.iter().filter(|e| e.target == id).collect();
        let mut needs: Vec<(String, String)> = wires
            .iter()
            .map(|e| (e.source.clone(), e.source_handle.clone()))
            .collect();
        if !wires.is_empty() {
            if let Some(node) = node_map.get(id.as_str()) {
                let mut refs = HashSet::new();
                collect_template_refs(&node.data, &mut refs);
                for r in refs {
                    needs.push((r, "*".to_string()));
                }
            }
        }
        for (from, out_name) in needs {
            let Some(seed_obj) = snapshot.seed_outputs.get(&from).and_then(|v| v.as_object()) else {
                continue;
            };
            if again.contains(&from) {
                continue;
            }
            // Packaged handled failure is complete.
            if seed_obj.len() == 1 && seed_obj.contains_key(ERROR_OUTPUT_HANDLE) {
                continue;
            }
            let Some(secret_handles) = snapshot.secret_outputs.get(&from) else {
                continue;
            };
            let needs_missing_secret = secret_handles.iter().any(|sh| {
                (out_name == "*" || out_name == *sh) && !seed_obj.contains_key(sh)
            });
            if !needs_missing_secret {
                continue;
            }
            let Some(maker) = node_map.get(from.as_str()) else {
                continue;
            };
            let safety = match maker.component_id.as_str() {
                "kineticflux.http_request" => {
                    let m = maker.data.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
                    let u = maker.data.get("url").and_then(|v| v.as_str()).unwrap_or("");
                    let mut h = HashMap::new();
                    if let Some(obj) = maker.data.get("headers").and_then(|v| v.as_object()) {
                        for (k, v) in obj {
                            if let Some(s) = v.as_str() {
                                h.insert(k.clone(), s.to_string());
                            }
                        }
                    }
                    repeat_safety_of_http_request(m, u, &h)
                }
                "core.database-query" => {
                    let sql = maker.data.get("sql").and_then(|v| v.as_str()).unwrap_or("");
                    repeat_safety_of_sql(sql)
                }
                "core.data-mapper" | "core.if-then-split" | "core.merge" | "core.error-handler" | "core.halt" | "core.flow_return"
                | "core.filter" | "core.csv-parser" | "core.json-transform" | "core.template-render"
                | "core.text-extract" | "core.image-resize" | "core.delay" | "core.logger" | "kineticflux.current_date" => {
                    RepeatSafety::ReadOnly
                }
                cid if crate::components::r2c_steps::is_r2c_step(cid) => {
                    match crate::components::r2c_steps::r2c_repeat_safety(cid, &maker.data) {
                        "read-only" => RepeatSafety::ReadOnly,
                        "idempotent" => RepeatSafety::Idempotent,
                        _ => RepeatSafety::Unsafe,
                    }
                }
                cid if crate::components::r2d_steps::is_r2d_step(cid) => RepeatSafety::ReadOnly,
                cid if crate::components::triggers::is_generic_trigger(cid) => RepeatSafety::ReadOnly,
                cid if crate::connectors::registry::is_connector_step(cid) => {
                    crate::connectors::registry::repeat_safety(cid, &maker.data)
                }
                _ => RepeatSafety::Unsafe,
            };
            if matches!(safety, RepeatSafety::ReadOnly | RepeatSafety::Idempotent) {
                again.insert(from.clone());
                running.push(from);
            }
        }
    }
    again
}

fn harvest_secrets(snapshot: &RunSnapshot) -> (SecretTexts, HashSet<String>) {
    let mut st = SecretTexts::default();
    let mut set = HashSet::new();
    for s in &snapshot.secrets {
        if !s.is_empty() {
            st.add_stored(s);
            set.insert(s.clone());
        }
    }
    for cmap in snapshot.creds.values() {
        for (k, v) in cmap {
            let lk = k.to_ascii_lowercase();
            if v.is_empty() {
                continue;
            }
            if lk.contains("pass")
                || lk.contains("secret")
                || lk.contains("token")
                || lk.contains("key")
                || lk == "value"
                || lk == "authorization"
            {
                st.add_stored(v);
                set.insert(v.clone());
            }
        }
    }
    (st, set)
}

async fn wait_cancelled(rx: &watch::Receiver<bool>) {
    let mut crx = rx.clone();
    while !*crx.borrow() {
        if crx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn make_event(
    event_type: &str,
    run_id: &str,
    vertex_id: Option<&str>,
    ts: String,
    status: Option<&str>,
    reason: Option<&str>,
    reused_from_run_id: Option<&str>,
    error: Option<ErrorSummary>,
    frame: Option<&LoopFrame>,
    attempt: Option<usize>,
    max_tries: Option<usize>,
) -> RunEvent {
    let tag_vertex = matches!(
        event_type,
        "vertex-started"
            | "vertex-built"
            | "vertex-failed"
            | "vertex-failed-handled"
            | "vertex-cancelled"
            | "vertex-skipped"
            | "vertex-retrying"
    );
    RunEvent {
        event_type: event_type.to_string(),
        run_id: run_id.to_string(),
        vertex_id: vertex_id.map(str::to_string),
        ts,
        status: status.map(str::to_string),
        reason: reason.map(str::to_string),
        reused_from_run_id: reused_from_run_id.map(str::to_string),
        error,
        loop_vertex_id: if tag_vertex { frame.map(|f| f.loop_vertex_id.clone()) } else { None },
        iteration_index: if tag_vertex { frame.map(|f| f.iteration_index) } else { None },
        iteration_total: if tag_vertex { frame.map(|f| f.iteration_total) } else { None },
        loop_iteration_path: if tag_vertex { frame.map(|f| f.loop_iteration_path.clone()) } else { None },
        attempt,
        max_tries,
        output_summary: None,
        usage: None,
        dropped_usage: None,
        category: "terminal",
    }
}

fn attach_vertex_usage(
    ev: &mut RunEvent,
    vertex_id: &str,
    component_type: &str,
    r2c_state: &crate::components::r2c_steps::R2cRunState,
) {
    let pending = r2c_state.take_vertex_usage(vertex_id);
    if pending.is_empty() {
        return;
    }
    let (wire, dropped) = crate::components::r2c_steps::partition_llm_usage(
        &pending,
        vertex_id,
        component_type,
        &ev.ts,
    );
    ev.usage = wire;
    ev.dropped_usage = dropped;
}

fn canonical_output_key_order(component_id: &str) -> &'static [&'static str] {
    match component_id {
        "generic.webhook_trigger" => &["body", "headers", "query"],
        "core.csv-parser" => &["result", "rowCount", "errors"],
        "core.if-then-split" => &["then", "else"],
        "core.delay" => &["waitedMs", "startedAt", "resumedAt", "passthrough"],
        "core.json-transform" => &["result", "valid", "errors"],
        "core.loop" => &["item", "done"],
        "core.flow_return" => &["kind", "outputs"],
        "core.error-handler" => &["output", "wasError"],
        "core.filter" => &["filtered", "excluded", "count"],
        "core.template-render" => &["rendered", "byteLength"],
        _ => &[],
    }
}

/// Port of Node `executor.ts::summarizeOutput` (`SIZE_CAP = 10_000`).
fn summarize_output(
    component_id: &str,
    out_map: &BTreeMap<String, RawJson>,
    sec_snap: Option<&CompiledSecrets>,
    omit_null_result_in_size: bool,
) -> OutputSummary {
    const SIZE_CAP: usize = 10_000;
    let preferred = canonical_output_key_order(component_id);
    let mut keys = Vec::with_capacity(out_map.len());
    for &k in preferred {
        if out_map.contains_key(k) {
            keys.push(k.to_string());
        }
    }
    for k in out_map.keys() {
        if !preferred.contains(&k.as_str()) {
            keys.push(k.clone());
        }
    }

    let mut size: usize = 2; // `{}`
    let mut emitted = 0usize;
    for k in &keys {
        if size >= SIZE_CAP {
            size = SIZE_CAP;
            break;
        }
        let hv_opt = out_map.get(k);
        // JS `selectJsonPath` on falsy root produces `undefined`, which stays in
        // `Object.keys` but is omitted by `JSON.stringify`.
        if omit_null_result_in_size && k == "result" && hv_opt.is_some_and(|hv| hv.as_str() == "null") {
            continue;
        }
        if emitted > 0 {
            size = size.saturating_add(1); // `,`
        }
        emitted += 1;
        let k_json = serde_json::to_string(k).unwrap_or_default();
        size = size.saturating_add(k_json.encode_utf16().count()).saturating_add(1); // `:`
        if let Some(hv) = hv_opt {
            let v_str = match sec_snap {
                Some(snap) if !snap.is_empty() => redact_output_value(hv, snap).as_str().to_string(),
                _ => hv.as_str().to_string(),
            };
            size = size.saturating_add(v_str.encode_utf16().count());
        } else {
            size = size.saturating_add(4);
        }
        if size >= SIZE_CAP {
            size = SIZE_CAP;
            break;
        }
    }
    OutputSummary { keys, size }
}

/// Wrap a thrown component error matching Node `executor.ts:1702`.
fn wrap_component_thrown_error(
    component_id: &str,
    vertex_id: &str,
    mut err: NodeError,
) -> NodeError {
    if err.cancelled
        || err.taken_over
        || matches!(
            err.code.as_ref(),
            "ENGINE_VALIDATION_FAILED" | "OUTDATED_VERTEX" | "ENGINE_INVALID_GRAPH" | "ENGINE_CANCELLED"
        )
    {
        return err;
    }
    let prefix = format!("Component '{component_id}' at vertex '{vertex_id}' threw: ");
    if !err.message.starts_with(&prefix) {
        if err.code.as_ref() == "FAIL_FAST_ABORTED" {
            err.error_type = "EngineError";
        }
        err.message = format!("{prefix}{}", err.message);
    }
    err
}

fn tag_event_with_outer_frame(ev: &mut RunEvent, outer: &LoopFrame) {
    if ev.loop_vertex_id.is_some() {
        return;
    }
    if matches!(
        ev.event_type.as_str(),
        "vertex-started"
            | "vertex-built"
            | "vertex-failed"
            | "vertex-failed-handled"
            | "vertex-cancelled"
            | "vertex-skipped"
            | "vertex-retrying"
    ) {
        ev.loop_vertex_id = Some(outer.loop_vertex_id.clone());
        ev.iteration_index = Some(outer.iteration_index);
        ev.iteration_total = Some(outer.iteration_total);
        ev.loop_iteration_path = Some(outer.loop_iteration_path.clone());
    }
}

fn package_error_json(
    vertex_id: &str,
    component_id: &str,
    err: &NodeError,
    ts: &str,
    secrets: &HashSet<String>,
) -> RawJson {
    let clean_msg = redact_secrets(&err.message, secrets);
    let clean_user = match err.user_message.as_deref() {
        Some(u) => format_js_string(&redact_secrets(u, secrets)),
        None => "null".to_string(),
    };
    let json = format!(
        r#"{{"vertexId":{},"componentId":{},"errorType":{},"code":{},"message":{},"retryable":{},"userMessage":{},"timestamp":{}}}"#,
        format_js_string(vertex_id),
        format_js_string(component_id),
        format_js_string(err.error_type),
        format_js_string(err.code.as_ref()),
        format_js_string(&clean_msg),
        if err.retryable { "true" } else { "false" },
        clean_user,
        format_js_string(ts),
    );
    RawJson::from_string(json, 64).unwrap_or_else(|_| RawJson::literal("{}"))
}

fn error_summary_of_compiled(err: &NodeError, secrets: &CompiledSecrets) -> ErrorSummary {
    ErrorSummary {
        error_type: err.error_type.to_string(),
        code: Some(err.code.to_string()),
        message: secrets.redact_text(&err.message),
        retryable: err.retryable,
        user_message: err.user_message.as_deref().map(|u| secrets.redact_text(u)),
    }
}

fn error_summary_of(err: &NodeError, secrets: &HashSet<String>) -> ErrorSummary {
    ErrorSummary {
        error_type: err.error_type.to_string(),
        code: Some(err.code.to_string()),
        message: redact_secrets(&err.message, secrets),
        retryable: err.retryable,
        user_message: err.user_message.as_deref().map(|u| redact_secrets(u, secrets)),
    }
}

struct ScopeOutcome {
    outputs: BTreeMap<String, BTreeMap<String, RawJson>>,
    hashes: BTreeMap<String, String>,
    first_unhandled_error: Option<String>,
    first_error_summary: Option<ErrorSummary>,
    first_error_retry_after_ms: Option<u64>,
    failed: bool,
    cancelled: bool,
    halt_vertex_id: Option<String>,
    halt_reason: Option<String>,
    ran: HashSet<String>,
}

struct SharedRunCtx<'a> {
    snapshot: &'a RunSnapshot,
    prepared_replies: &'a HashMap<String, Arc<str>>,
    opts: &'a EngineOptions,
    witness: &'a EffectWitness,
    attempt_counters: &'a Arc<Mutex<HashMap<String, usize>>>,
    secret_set: &'a HashSet<String>,
    made_again: &'a HashSet<String>,
    run_started_at: String,
    run_cancel_rx: watch::Receiver<bool>,
    budget_run_id: u64,
    recorded_artifacts: Arc<Mutex<Vec<crate::components::r2a_steps::RecordedArtifact>>>,
    r2c_state: Arc<crate::components::r2c_steps::R2cRunState>,
    live_secrets: Arc<Mutex<SecretTexts>>,
    failures: Arc<Mutex<Vec<VertexFailure>>>,
    unsafe_steps: Arc<Mutex<HashSet<String>>>,
    masked_seeds: Arc<Mutex<HashSet<String>>>,
    reduced_outputs: Arc<Mutex<Vec<String>>>,
    taken_over: Arc<AtomicBool>,
    effect_scope: Arc<crate::repeat_safety::EffectScope>,
    kept: KeptResultsPart,
}

fn record_reduced_output(list: &Mutex<Vec<String>>, vertex_id: &str) {
    let mut g = list.lock().expect("reduced outputs lock");
    if !g.iter().any(|id| id == vertex_id) {
        g.push(vertex_id.to_string());
    }
}

fn node_repeat_safety(node: &SnapshotNode, data: &serde_json::Value) -> RepeatSafety {
    match node.component_id.as_str() {
        "kineticflux.http_request" => {
            let method = data.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
            let url = data.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let mut headers = HashMap::new();
            if let Some(hobj) = data.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in hobj {
                    if let Some(vs) = v.as_str() {
                        headers.insert(k.clone(), vs.to_string());
                    }
                }
            }
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(qp) = data.get("queryParams").and_then(|v| v.as_object()) {
                for (k, v) in qp {
                    let vs = match v {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    ser.append_pair(k, &vs);
                }
            }
            let query_part = format!("?{}", ser.finish());
            let s1 = repeat_safety_of_http_request(method, url, &headers);
            let s2 = repeat_safety_of_http_request(method, &query_part, &headers);
            let safety = if s1 == RepeatSafety::Unsafe || s2 == RepeatSafety::Unsafe {
                RepeatSafety::Unsafe
            } else {
                s1
            };
            if safety == RepeatSafety::Unsafe
                && data.get("retryNonIdempotent").and_then(|v| v.as_bool()) == Some(true)
            {
                RepeatSafety::Idempotent
            } else {
                safety
            }
        }
        "core.database-query" => data
            .get("sql")
            .and_then(|v| v.as_str())
            .map(repeat_safety_of_sql)
            .unwrap_or(RepeatSafety::Unsafe),
        cid if crate::components::r2a_steps::is_r2a_step(cid) => {
            match crate::components::r2a_steps::r2a_repeat_safety(cid, data) {
                "read-only" => RepeatSafety::ReadOnly,
                "idempotent" => RepeatSafety::Idempotent,
                _ => RepeatSafety::Unsafe,
            }
        }
        cid if crate::components::r2b_steps::is_r2b_step(cid) => RepeatSafety::Unsafe,
        cid if crate::components::r2c_steps::is_r2c_step(cid) => {
            match crate::components::r2c_steps::r2c_repeat_safety(cid, data) {
                "read-only" => RepeatSafety::ReadOnly,
                "idempotent" => RepeatSafety::Idempotent,
                _ => RepeatSafety::Unsafe,
            }
        }
        cid if crate::components::r2d_steps::is_r2d_step(cid) => RepeatSafety::ReadOnly,
        cid if crate::components::triggers::is_generic_trigger(cid) => RepeatSafety::ReadOnly,
        cid if crate::connectors::registry::is_connector_step(cid) => {
            crate::connectors::registry::repeat_safety(cid, data)
        }
        "core.loop" | "core.loop-end" => RepeatSafety::ReadOnly,
        cid if crate::components::core_steps::is_core_step(cid) => RepeatSafety::ReadOnly,
        "core.if-then-split" | "core.merge" | "core.delay"
        | "core.data-mapper" | "core.json-transform" | "core.template-render"
        | "core.csv-parser" | "core.text-extract" | "core.image-resize" | "core.halt"
        | "core.flow_return" | "core.error-handler" | "core.logger"
        | "kineticflux.current_date" | "core.filter" => RepeatSafety::ReadOnly,
        _ => RepeatSafety::Unsafe,
    }
}

fn error_evidence_of(err: &NodeError) -> crate::repeat_safety::ErrorEvidence {
    let mut ev = err.evidence.clone();
    if err.taken_over || err.error_kind == Some("OUTDATED_VERTEX") {
        ev.proven_not_applied = true;
    }
    if err.code == "ENGINE_VALIDATION_FAILED" {
        ev.input_refused = true;
        ev.proven_not_applied = true;
    }
    if err.repeat_unsafe {
        ev.is_repeat_unsafe_mark = true;
    }
    ev
}

/// Central `may_repeat_after` check for EVERY step (including `core.loop` and `kineticflux.agent`).
/// Matches Node `runner/src/engine/executor.ts:1663-1675`.
fn finalize_step_error(
    step_scope: &Arc<crate::repeat_safety::EffectScope>,
    scope_guard: crate::repeat_safety::EffectStepGuard,
    err: &mut NodeError,
    step_timed_out: bool,
    run_cancelled: bool,
    node_id: &str,
    step_timeout_ms: Option<u64>,
) {
    if err.taken_over {
        let ev = error_evidence_of(err);
        scope_guard.finish_err(&ev);
        return;
    }
    if run_cancelled || err.cancelled {
        *err = NodeError::cancelled();
        let ev = crate::repeat_safety::ErrorEvidence {
            is_lost_answer: true,
            ..Default::default()
        };
        scope_guard.finish_err(&ev);
        return;
    }
    if step_timed_out {
        step_scope.note_write_applied();
        let ev = crate::repeat_safety::ErrorEvidence {
            is_transient_transport: true,
            is_lost_answer: true,
            ..Default::default()
        };
        let repeat_unsafe = !step_scope.may_repeat_after(&ev, crate::repeat_safety::RepeatWhen::Later);
        *err = NodeError::timeout(
            format!("Step '{node_id}' timed out after {}ms", step_timeout_ms.unwrap_or(0)),
            repeat_unsafe,
        );
        scope_guard.finish_err(&ev);
        return;
    }
    let ev = error_evidence_of(err);
    let scope_repeat_unsafe = !step_scope.may_repeat_after(&ev, crate::repeat_safety::RepeatWhen::Later);
    if scope_repeat_unsafe {
        err.repeat_unsafe = true;
    }
    if err.repeat_unsafe {
        err.retryable = false;
    }
    scope_guard.finish_err(&ev);
}

pub fn mgr_validate_http_request_inputs(
    data: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    crate::input_schema::validate_http_request(data).map_err(|issues| issues[0].format_short())
}
pub fn mgr_validate_http_request_v10_inputs(
    data: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    crate::input_schema::validate_http_request_v10(data).map_err(|issues| issues[0].format_short())
}
pub fn mgr_validate_database_query_inputs(
    data: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    crate::input_schema::validate_database_query(data).map_err(|issues| issues[0].format_short())
}
pub fn mgr_validate_loop_inputs(
    data: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    crate::input_schema::validate_loop(data).map_err(|issues| issues[0].format_short())
}
pub fn mgr_validate_merge_inputs(
    data: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    crate::input_schema::validate_merge(data).map_err(|issues| issues[0].format_short())
}
pub fn mgr_validate_if_then_split_inputs(
    data: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    crate::input_schema::validate_if_then_split(data).map_err(|issues| issues[0].format_short())
}

fn validate_vertex_inputs(
    vertex_id: &str,
    res: Result<serde_json::Value, Vec<crate::input_schema::ValidationIssue>>,
) -> Result<serde_json::Value, NodeError> {
    res.map_err(|issues| {
        NodeError::validation(crate::input_schema::format_vertex_validation_error(
            vertex_id, &issues,
        ))
    })
}

fn compute_success_joins(
    scope_graph: &ScopeGraph,
    node_map: &HashMap<&str, &SnapshotNode>,
    edges: &[SnapshotEdge],
) -> HashSet<String> {
    let scope_node_ids = scope_graph.vertices();
    let scope_set: HashSet<&str> = scope_node_ids.iter().map(String::as_str).collect();
    let mut steps: Vec<JoinStep> = Vec::with_capacity(scope_node_ids.len());
    let mut outside_seen: HashSet<&str> = HashSet::new();
    let mut join_edges: Vec<JoinEdge> = Vec::new();

    for id in scope_node_ids {
        let node = node_map[id.as_str()];
        let excl = if node.component_id == "core.if-then-split" {
            vec!["then".to_string(), "else".to_string()]
        } else {
            Vec::new()
        };
        let dead = if node.component_id == "core.loop" {
            vec!["item".to_string()]
        } else {
            Vec::new()
        };
        steps.push(JoinStep {
            id: node.id.clone(),
            exclusive_outputs: excl,
            dead_outputs: dead,
            needs: Vec::new(),
        });
    }
    for id in scope_node_ids {
        for &edge_idx in scope_graph.incoming_edge_indices(id) {
            let e = &edges[edge_idx];
            if !scope_set.contains(e.source.as_str()) && outside_seen.insert(e.source.as_str()) {
                steps.push(JoinStep {
                    id: e.source.clone(),
                    exclusive_outputs: Vec::new(),
                    dead_outputs: Vec::new(),
                    needs: Vec::new(),
                });
            }
            join_edges.push(JoinEdge {
                from: e.source.clone(),
                output: e.source_handle.clone(),
                to: e.target.clone(),
                input: e.target_handle.clone(),
                is_error: e.is_error_edge(),
            });
        }
    }
    analyze_joins(&steps, &join_edges)
}

fn redact_output_value(val: &RawJson, secrets: &CompiledSecrets) -> RawJson {
    if secrets.is_empty() {
        return val.clone();
    }
    if let Some(cleaned) = secrets.redact_raw_json_str(val.as_str()) {
        if let Ok(rj) = RawJson::from_string(cleaned, DEFAULT_MAX_DEPTH) {
            return rj;
        }
    }
    val.clone()
}

struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

pub async fn execute_run(
    snapshot: &RunSnapshot,
    prepared_replies: &HashMap<String, Arc<str>>,
    opts: &EngineOptions,
) -> RunResult {
    let made_again = saved_outputs_to_make_again(snapshot);
    let reused: HashSet<String> = snapshot
        .seed_outputs
        .iter()
        .filter(|(id, v)| v.is_object() && !made_again.contains(*id))
        .map(|(id, _)| id.clone())
        .collect();

    // E7: Refuse unknown component or mismatched version BEFORE emitting run-started or running step 0.
    if let Err(msg) = validate_snapshot_components(snapshot, &reused, &opts.connector_descs) {
        return RunResult {
            status: "FAILED".to_string(),
            events: Vec::new(),
            event_count: 0,
            outputs: BTreeMap::new(),
            hashes: BTreeMap::new(),
            effects: Vec::new(),
            recorded_artifacts: Vec::new(),
            billing_usage: Vec::new(),
            content_blocks: Vec::new(),
            step_logs: Vec::new(),
            error: Some(msg.clone()),
            failures: vec![VertexFailure {
                vertex_id: String::new(),
                component_type: String::new(),
                error_type: "EngineValidationError".to_string(),
                code: Some("ENGINE_VALIDATION_FAILED".to_string()),
                message: msg,
                retryable: false,
                user_message: None,
                handled: false,
                retry_after_ms: None,
            }],
            unsafe_steps: HashSet::new(),
            changing_steps: HashSet::new(),
            masked_seeds: HashSet::new(),
            reduced_outputs: Vec::new(),
            halt_vertex_id: None,
            taken_over: false,
            is_event_declined: false,
        };
    }

    // R1h.2: Refuse >max_json_depth nesting in trigger inputs or seed outputs before running step 0.
    let depth_err = snapshot
        .inputs
        .values()
        .find_map(|v| crate::raw_json::check_value_depth(v, opts.max_json_depth).err())
        .or_else(|| {
            snapshot
                .seed_outputs
                .values()
                .find_map(|v| crate::raw_json::check_value_depth(v, opts.max_json_depth).err())
        });
    if let Some(err) = depth_err {
        let msg = err.to_string();
        return RunResult {
            status: "FAILED".to_string(),
            events: Vec::new(),
            event_count: 0,
            outputs: BTreeMap::new(),
            hashes: BTreeMap::new(),
            effects: Vec::new(),
            recorded_artifacts: Vec::new(),
            billing_usage: Vec::new(),
            content_blocks: Vec::new(),
            step_logs: Vec::new(),
            error: Some(msg.clone()),
            failures: vec![VertexFailure {
                vertex_id: String::new(),
                component_type: String::new(),
                error_type: "EngineError".to_string(),
                code: Some("INVALID_INPUT".to_string()),
                message: msg,
                retryable: false,
                user_message: None,
                handled: false,
                retry_after_ms: None,
            }],
            unsafe_steps: HashSet::new(),
            changing_steps: HashSet::new(),
            masked_seeds: HashSet::new(),
            reduced_outputs: Vec::new(),
            halt_vertex_id: None,
            taken_over: false,
            is_event_declined: false,
        };
    }

    let (harvested, mut secret_set) = harvest_secrets(snapshot);
    let live_secrets = if let Some(ref shared_sec) = opts.run_secrets {
        let mut g = shared_sec.lock().expect("shared run secrets lock");
        for s in harvested.long_set() {
            g.add_stored(s);
        }
        for s in &snapshot.secrets {
            if !s.is_empty() {
                g.add_stored(s);
            }
        }
        for v in opts.secret_values_by_ref_id.values() {
            if !v.is_empty() {
                g.add_stored(v);
                secret_set.insert(v.clone());
            }
        }
        drop(g);
        Arc::clone(shared_sec)
    } else {
        let mut secrets = harvested;
        for v in opts.secret_values_by_ref_id.values() {
            if !v.is_empty() {
                secrets.add_stored(v);
                secret_set.insert(v.clone());
            }
        }
        Arc::new(Mutex::new(secrets))
    };
    let failures = Arc::new(Mutex::new(Vec::<VertexFailure>::new()));
    let unsafe_steps = Arc::new(Mutex::new(HashSet::<String>::new()));
    let masked_seeds = Arc::new(Mutex::new(HashSet::<String>::new()));
    let reduced_outputs = Arc::new(Mutex::new(Vec::<String>::new()));
    let taken_over = Arc::new(AtomicBool::new(false));
    let timed_out = Arc::new(AtomicBool::new(false));
    let root_scope = opts
        .effect_scope
        .clone()
        .unwrap_or_else(crate::repeat_safety::EffectScope::root);
    let init_cancelled = opts.cancel_rx.as_ref().is_some_and(|r| *r.borrow());
    let (cancel_tx, cancel_rx) = watch::channel(init_cancelled);

    // Bridge external cancellation signal into run_cancel_tx (aborted automatically on Drop).
    let _ext_bridge = AbortOnDrop(opts.cancel_rx.clone().map(|mut erx| {
        let ctx = cancel_tx.clone();
        tokio::spawn(async move {
            while !*erx.borrow() {
                if erx.changed().await.is_err() {
                    return;
                }
            }
            let _ = ctx.send(true);
        })
    }));

    // Optional run-level deadline timer (aborted automatically on Drop).
    let _timeout_task = AbortOnDrop(opts.run_timeout_ms.map(|ms| {
        let ctx = cancel_tx.clone();
        let to_flag = Arc::clone(&timed_out);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            to_flag.store(true, Ordering::SeqCst);
            let _ = ctx.send(true);
        })
    }));

    let witness = EffectWitness::default();
    let attempt_counters: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let run_started_at = (opts.clock)();
    let flow_span = telemetry::flow_span(&live_secrets);
    let _budget_guard = opts.memory_budget.as_ref().map(|b| {
        let rid = b.next_run_id();
        b.register_run(rid)
    });
    let budget_run_id = _budget_guard.as_ref().map(|g| g.run_id()).unwrap_or(0);
    let mut events = EventSink::new_with_budget(
        opts.collect_events,
        opts.memory_budget.as_ref(),
        budget_run_id,
        opts.event_callback.clone(),
    );
    events.push(make_event(
        "run-started",
        &snapshot.run_id,
        None,
        run_started_at.clone(),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ));

    if is_event_declined(snapshot, opts) {
        let scope_nodes: Vec<String> = snapshot.nodes.iter().map(|n| n.id.clone()).collect();
        let node_id_set: HashSet<&str> = scope_nodes.iter().map(String::as_str).collect();
        let loop_pairs: Vec<LoopPair> = snapshot
            .nodes
            .iter()
            .filter(|n| n.component_id == "core.loop")
            .filter_map(|n| {
                let eid = n.data.get("endVertexId").and_then(|v| v.as_str())?;
                if !eid.is_empty() && node_id_set.contains(eid) {
                    Some(LoopPair {
                        loop_id: n.id.clone(),
                        end_id: eid.to_string(),
                    })
                } else {
                    None
                }
            })
            .collect();
        let fg = ScopeGraph::for_flow(&scope_nodes, loop_pairs, &snapshot.edges);
        let order = fg.topological_order(&snapshot.edges).unwrap_or(scope_nodes);
        for vid in order {
            events.push(make_event(
                "vertex-skipped",
                &snapshot.run_id,
                Some(&vid),
                (opts.clock)(),
                None,
                Some("conditional-branch-not-taken"),
                None,
                None,
                None,
                None,
                None,
            ));
        }
        // Guards drop automatically.
        events.push(make_event(
            "run-finished",
            &snapshot.run_id,
            None,
            (opts.clock)(),
            Some("SUCCEEDED"),
            None,
            None,
            None,
            None,
            None,
            None,
        ));
        events.close();
        return RunResult {
            status: "SUCCEEDED".to_string(),
            event_count: events.count,
            events: events.events,
            outputs: BTreeMap::new(),
            hashes: BTreeMap::new(),
            effects: Vec::new(),
            recorded_artifacts: Vec::new(),
            billing_usage: Vec::new(),
            content_blocks: Vec::new(),
            step_logs: Vec::new(),
            error: None,
            failures: Vec::new(),
            unsafe_steps: HashSet::new(),
            changing_steps: HashSet::new(),
            masked_seeds: HashSet::new(),
            reduced_outputs: Vec::new(),
            halt_vertex_id: None,
            taken_over: false,
            is_event_declined: true,
        };
    }

    let recorded_artifacts = Arc::new(Mutex::new(Vec::new()));
    let r2c_clock: Option<Arc<dyn Fn() -> String + Send + Sync>> = Some(Arc::clone(&opts.clock));
    let mut r2c_state = crate::components::r2c_steps::R2cRunState::with_runtime(
        snapshot.run_id.clone(),
        r2c_clock,
        Some(Arc::clone(&live_secrets)),
        opts.content_block_callback.clone(),
        opts.log_stream_callback.clone(),
        opts.vertex_log_callback.clone(),
    );
    r2c_state.circuit_breaker = opts.circuit_breaker.clone();
    r2c_state.on_customer_agent = opts.on_customer_agent;
    let r2c_state = Arc::new(r2c_state);
    let kept_run = KeptResultsPart::new_run(resolve_run_kept_results_max_mb(opts.run_kept_results_max_mb));
    let _kept_run_guard = KeptCloseGuard(kept_run.clone());
    let shared = SharedRunCtx {
        snapshot,
        prepared_replies,
        opts,
        witness: &witness,
        attempt_counters: &attempt_counters,
        secret_set: &secret_set,
        made_again: &made_again,
        run_started_at,
        run_cancel_rx: cancel_rx,
        budget_run_id,
        recorded_artifacts: Arc::clone(&recorded_artifacts),
        r2c_state: Arc::clone(&r2c_state),
        live_secrets: Arc::clone(&live_secrets),
        failures: Arc::clone(&failures),
        unsafe_steps: Arc::clone(&unsafe_steps),
        masked_seeds: Arc::clone(&masked_seeds),
        reduced_outputs: Arc::clone(&reduced_outputs),
        taken_over: Arc::clone(&taken_over),
        effect_scope: Arc::clone(&root_scope),
        kept: kept_run,
    };

    let scope_nodes: Vec<String> = snapshot.nodes.iter().map(|n| n.id.clone()).collect();
    let node_id_set: HashSet<&str> = scope_nodes.iter().map(String::as_str).collect();
    let flow_loop_pairs: Vec<LoopPair> = snapshot
        .nodes
        .iter()
        .filter(|n| n.component_id == "core.loop")
        .filter_map(|n| {
            let eid = n.data.get("endVertexId").and_then(|v| v.as_str())?;
            if !eid.is_empty() && node_id_set.contains(eid) {
                Some(LoopPair {
                    loop_id: n.id.clone(),
                    end_id: eid.to_string(),
                })
            } else {
                None
            }
        })
        .collect();
    let flow_graph = ScopeGraph::for_flow(&scope_nodes, flow_loop_pairs, &snapshot.edges);
    let base_outputs = BTreeMap::new();
    let base_status = HashMap::new();
    let base_error_branches = HashMap::new();
    let base_stand_ins = HashSet::new();
    let outcome = flow_span.around(execute_scope(
        &shared,
        &flow_graph,
        &base_outputs,
        &base_status,
        &base_error_branches,
        &base_stand_ins,
        None,
        &mut events,
        None,
        true,
        0,
    ))
    .await;

    drop(_timeout_task);
    drop(_ext_bridge);

    let ext_cancelled = opts.cancel_rx.as_ref().is_some_and(|r| *r.borrow());
    let status = if outcome.cancelled {
        if timed_out.load(Ordering::SeqCst) && !ext_cancelled {
            "TIMED_OUT"
        } else {
            "CANCELLED"
        }
    } else if outcome.failed {
        "FAILED"
    } else {
        "SUCCEEDED"
    };
    events.push(make_event(
        "run-finished",
        &snapshot.run_id,
        None,
        (opts.clock)(),
        Some(status),
        None,
        None,
        None,
        None,
        None,
        None,
    ));
    events.close();

    // E5: Scrub secrets from persisted outputs (including lazily resolved connector creds).
    // Take an immutable snapshot rather than emptying `live_secrets`, because `WorkerLogger`
    // may still need the secret set to redact terminal error messages after `execute_run` returns.
    let final_secrets = live_secrets.lock().expect("live secrets lock").snapshot();
    let mut clean_outputs = BTreeMap::new();
    for (vid, handles) in outcome.outputs {
        let mut hmap = BTreeMap::new();
        for (hk, hv) in saved_outputs(snapshot, &vid, &handles).iter() {
            hmap.insert(hk.clone(), redact_output_value(hv, &final_secrets));
        }
        clean_outputs.insert(vid, hmap);
    }

    let mut collected_failures = failures.lock().expect("failures lock").clone();
    for f in &mut collected_failures {
        f.message = final_secrets.redact_text(&f.message);
        f.user_message = f.user_message.as_deref().map(|u| final_secrets.redact_text(u));
    }

    let mut all_unsafe = root_scope.unsafe_steps();
    all_unsafe.extend(unsafe_steps.lock().expect("unsafe steps lock").iter().cloned());
    let mut all_changing = root_scope.changing_steps();
    all_changing.extend(all_unsafe.iter().cloned());

    flow_span.around(r2c_state.drain_run_disposers()).await;

    RunResult {
        status: status.to_string(),
        event_count: events.count,
        events: events.events,
        outputs: clean_outputs,
        hashes: outcome.hashes,
        effects: witness.snapshot(),
        recorded_artifacts: recorded_artifacts.lock().expect("artifacts lock").clone(),
        billing_usage: r2c_state.snapshot_billing_usage(),
        content_blocks: r2c_state.snapshot_content_blocks(),
        step_logs: r2c_state.snapshot_step_logs(),
        error: outcome.first_unhandled_error.map(|e| final_secrets.redact_text(&e)),
        failures: collected_failures,
        unsafe_steps: all_unsafe,
        changing_steps: all_changing,
        masked_seeds: masked_seeds.lock().expect("masked seeds lock").clone(),
        reduced_outputs: reduced_outputs.lock().expect("reduced outputs lock").clone(),
        halt_vertex_id: outcome.halt_vertex_id,
        taken_over: taken_over.load(Ordering::SeqCst),
        is_event_declined: false,
    }
}

fn mirror_live_output(
    opts: &EngineOptions,
    is_outer: bool,
    vertex_id: &str,
    out_map: &BTreeMap<String, RawJson>,
) {
    if is_outer {
        if let Some(ref live) = opts.live_outputs {
            live.lock()
                .expect("live_outputs lock")
                .insert(vertex_id.to_string(), out_map.clone());
        }
    }
}

fn is_event_declined(snapshot: &RunSnapshot, opts: &EngineOptions) -> bool {
    let has_any_filter = snapshot.nodes.iter().any(|n| {
        opts.trigger_event_filters.contains_key(&n.component_id)
            || crate::connectors::registry::trigger_event_filter(&n.component_id).is_some()
    });
    if !has_any_filter {
        return false;
    }
    let triggers: Vec<&SnapshotNode> = snapshot
        .nodes
        .iter()
        .filter(|n| {
            crate::components::triggers::is_generic_trigger(&n.component_id)
                || crate::connectors::registry::is_connector_trigger(&n.component_id)
                || opts.trigger_event_filters.contains_key(&n.component_id)
        })
        .collect();
    let started: Vec<&SnapshotNode> = triggers
        .iter()
        .copied()
        .filter(|n| snapshot.inputs.contains_key(&n.id))
        .collect();
    let judged = if !started.is_empty() { started } else { triggers };
    if judged.is_empty() {
        return false;
    }
    judged.iter().all(|v| {
        let override_filter = opts.trigger_event_filters.get(&v.component_id);
        let builtin_filter = crate::connectors::registry::trigger_event_filter(&v.component_id);
        if override_filter.is_none() && builtin_filter.is_none() {
            return false;
        }
        if snapshot.seed_outputs.contains_key(&v.id) {
            return false;
        }
        let mut given = match v.data.as_object() {
            Some(m) => m.clone(),
            None => serde_json::Map::new(),
        };
        crate::components::triggers::apply_seed(&mut given, snapshot.inputs.get(&v.id));
        // JS: `const event = given['body'] ?? given['data'];`
        let event_opt = match given.get("body") {
            Some(val) if !val.is_null() => Some(val),
            _ => match given.get("data") {
                Some(val) if !val.is_null() => Some(val),
                _ => None,
            },
        };
        let Some(event) = event_opt else {
            return false;
        };
        if event.as_str() == Some("") {
            return false;
        }
        let raw_owned;
        let raw: &serde_json::Value = if let Some(s) = event.as_str() {
            match crate::raw_json::parse_json_value_js(s) {
                Ok(parsed) => {
                    raw_owned = parsed;
                    &raw_owned
                }
                Err(_) => return false,
            }
        } else {
            event
        };
        let headers = crate::components::triggers::filter_headers(given.get("headers"));
        let args = crate::components::triggers::EventFilterArgs {
            settings: &v.data,
            raw,
            headers,
        };
        if let Some(accepts) = override_filter {
            !accepts(&args)
        } else if let Some(accepts) = builtin_filter {
            !accepts(&args)
        } else {
            false
        }
    })
}

fn is_handled_failure_output(handles: &BTreeMap<String, RawJson>) -> bool {
    handles.len() == 1 && handles.contains_key(ERROR_OUTPUT_HANDLE)
}

#[allow(clippy::too_many_arguments)]
fn execute_scope<'a>(
    shared: &'a SharedRunCtx<'a>,
    scope_graph: &'a ScopeGraph,
    base_outputs: &'a BTreeMap<String, BTreeMap<String, RawJson>>,
    base_status: &'a HashMap<String, VertexStatus>,
    base_error_branches: &'a HashMap<String, bool>,
    base_stand_ins: &'a HashSet<String>,
    seed_inputs: Option<&'a HashMap<String, serde_json::Value>>,
    events: &'a mut EventSink,
    loop_frame: Option<&'a LoopFrame>,
    is_outer: bool,
    loop_depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ScopeOutcome> + Send + 'a>> {
    Box::pin(async move {
    if shared.opts.parallel_branches && is_outer {
        return execute_scope_parallel(shared, scope_graph, base_outputs, base_status, base_error_branches, base_stand_ins, seed_inputs, events, loop_depth).await;
    }

    let snapshot = shared.snapshot;
    let opts = shared.opts;
    let scope_node_ids = scope_graph.vertices();
    let scope_set: HashSet<&str> = scope_node_ids.iter().map(String::as_str).collect();
    let node_map: HashMap<&str, &SnapshotNode> = snapshot
        .nodes
        .iter()
        .filter(|n| scope_set.contains(n.id.as_str()))
        .map(|n| (n.id.as_str(), n))
        .collect();

    let order = match scope_graph.topological_order(&snapshot.edges) {
        Ok(o) => o,
        Err(msg) => {
            if is_outer {
                shared.failures.lock().expect("failures lock").push(VertexFailure {
                    vertex_id: String::new(),
                    component_type: "engine".to_string(),
                    error_type: "EngineError".to_string(),
                    code: Some("ENGINE_CYCLE_DETECTED".to_string()),
                    message: msg.clone(),
                    retryable: false,
                    user_message: None,
                    handled: false,
                    retry_after_ms: None,
                });
            }
            return ScopeOutcome {
                outputs: base_outputs.clone(),
                hashes: BTreeMap::new(),
                first_unhandled_error: Some(msg.clone()),
                first_error_summary: Some(ErrorSummary {
                    error_type: "EngineError".to_string(),
                    code: Some("ENGINE_CYCLE_DETECTED".to_string()),
                    message: msg,
                    retryable: false,
                    user_message: None,
                }),
                first_error_retry_after_ms: None,
                failed: true,
                cancelled: false,
                halt_vertex_id: None,
                halt_reason: None,
                ran: HashSet::new(),
            };
        }
    };
    let success_joins = compute_success_joins(scope_graph, &node_map, &snapshot.edges);

    let mut outputs = base_outputs.clone();
    let mut status = base_status.clone();
    let mut hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut error_branches: HashMap<String, bool> = base_error_branches.clone();
    let mut stand_ins: HashSet<String> = base_stand_ins.clone();
    let mut scope_failures: Vec<VertexFailure> = Vec::new();
    let mut late: HashSet<String> = HashSet::new();
    let mut ran: HashSet<String> = HashSet::new();
    let mut ran_in_items: HashMap<String, HashSet<String>> = HashMap::new();
    let mut halt = false;
    let mut failed = false;
    let mut cancelled = false;
    let mut halt_vertex_id: Option<String> = None;
    let mut halt_reason: Option<String> = None;
    let mut first_unhandled_error: Option<String> = None;
    let mut first_error_summary: Option<ErrorSummary> = None;
    let mut first_error_retry_after_ms: Option<u64> = None;

    for node_id in order {
        let node = node_map[node_id.as_str()];
        let runs_here = scope_graph.runs_here(&node.id);
        let incoming_indices: Vec<usize> = if late.is_empty() {
            scope_graph.incoming_edge_indices(&node.id).to_vec()
        } else {
            scope_graph.incoming_edge_indices_with_extra(&node.id, |e| {
                late.contains(&e.from)
                    && edge_carries_value(&snapshot.edges[e.edge_idx], &outputs, &status)
            })
        };
        let incoming: Vec<&SnapshotEdge> = incoming_indices
            .iter()
            .map(|&idx| &snapshot.edges[idx])
            .filter(|e| scope_set.contains(e.source.as_str()) || base_status.contains_key(&e.source))
            .collect();

        if is_outer {
            let edge_refs: Vec<IncomingEdgeRef> = snapshot
                .edges
                .iter()
                .filter(|e| e.target == node.id)
                .map(|e| IncomingEdgeRef {
                    from_vertex_id: e.source.clone(),
                    from_output_name: e.source_handle.clone(),
                    to_input_name: e.target_handle.clone(),
                })
                .collect();
            let ver_str = match &node.component_version {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            if let Ok(dj) = RawJson::from_string(node.data.to_string(), opts.max_json_depth.max(600)) {
                if let Ok(h) = compute_vertex_config_hash(&node.component_id, &ver_str, &dj, &edge_refs) {
                    hashes.insert(node.id.clone(), h);
                }
            }
        }

        // E6: Reuse seed outputs (if valid and not stale / not forced to make again).
        let is_reused_node = is_outer
            && !shared.made_again.contains(&node.id)
            && snapshot.seed_outputs.contains_key(&node.id);
        let mut join = resolve_join(&incoming, &outputs, &status, &error_branches, &stand_ins, success_joins.contains(&node.id));
        let starts_late = !runs_here && {
            let is_due = is_reused_node
                || !ran_in_items.values().any(|ids| ids.contains(&node.id));
            incoming.iter().any(|e| {
                edge_carries_value(e, &outputs, &status)
                    && ((late.contains(&e.source) && scope_graph.is_beside_loops(e, &late))
                        || (is_due
                            && (e.is_error_edge() || error_branches.get(&e.source) == Some(&true))
                            && (late.contains(&e.source) || scope_graph.is_from_outside_loops(e))))
            })
        };
        if !runs_here && !starts_late {
            let as_wired = if status.contains_key(&node.id) {
                None
            } else {
                let all_in: Vec<&SnapshotEdge> = scope_graph
                    .all_incoming_edge_indices(&node.id)
                    .into_iter()
                    .map(|idx| &snapshot.edges[idx])
                    .filter(|e| scope_set.contains(e.source.as_str()) || base_status.contains_key(&e.source))
                    .collect();
                Some(resolve_join(&all_in, &outputs, &status, &error_branches, &stand_ins, success_joins.contains(&node.id)))
            };
            join = match as_wired {
                Some(j) if j.error_branch == Some(false) => j,
                _ => JoinDecision {
                    run: false,
                    reason: Some("conditional-branch-not-taken"),
                    error_branch: None,
                    is_join: false,
                    error_fired: false,
                    stand_in: false,
                },
            };
        }
        let settle_join = |j: &JoinDecision, eb_map: &mut HashMap<String, bool>, si_set: &mut HashSet<String>| {
            if let Some(eb) = j.error_branch {
                eb_map.insert(node.id.clone(), eb);
            }
            if j.stand_in || incoming.iter().any(|e| si_set.contains(&e.source)) {
                si_set.insert(node.id.clone());
            }
        };
        if !runs_here && join.run {
            late.insert(node.id.clone());
        }

        let seed_is_stale = join.error_branch == Some(false) || (!runs_here && !join.run);
        if is_outer && !seed_is_stale && !shared.made_again.contains(&node.id) {
            if let Some(seed_obj) = snapshot.seed_outputs.get(&node.id).and_then(|v| v.as_object()) {
                let is_masked = seed_obj.get(MASKED_SEED_KEY).and_then(|v| v.as_bool()) == Some(true);
                if is_masked {
                    shared.masked_seeds.lock().expect("masked seeds lock").insert(node.id.clone());
                    record_reduced_output(&shared.reduced_outputs, &node.id);
                }
                let mut hmap = BTreeMap::new();
                for (k, v) in seed_obj {
                    if k == MASKED_SEED_KEY || k == RAN_IN_ITEMS_KEY {
                        continue;
                    }
                    if let Ok(rj) = RawJson::from_string(v.to_string(), opts.max_json_depth) {
                        hmap.insert(k.clone(), rj);
                    }
                }
                if scope_graph.has_late_handlers(&node.id, &snapshot.edges) {
                    let saved = seed_obj
                        .get(RAN_IN_ITEMS_KEY)
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect::<HashSet<_>>()
                        })
                        .unwrap_or_else(|| {
                            scope_graph
                                .body_of(&node.id)
                                .map(|body| body.iter().cloned().collect())
                                .unwrap_or_default()
                        });
                    ran_in_items.insert(node.id.clone(), saved);
                }
                let st = if is_handled_failure_output(&hmap) {
                    VertexStatus::FailedHandled
                } else {
                    VertexStatus::Built
                };
                mirror_live_output(opts, scope_graph.scope().is_none(), &node.id, &hmap);
                outputs.insert(node.id.clone(), hmap);
                status.insert(node.id.clone(), st);
                settle_join(&join, &mut error_branches, &mut stand_ins);
                events.push(make_event(
                    "vertex-skipped",
                    &snapshot.run_id,
                    Some(&node.id),
                    (opts.clock)(),
                    None,
                    Some("reused-from-prior-run"),
                    snapshot.seed_source_run_id.as_deref(),
                    None,
                    loop_frame,
                    None,
                    None,
                ));
                continue;
            }
        }

        if halt || cancelled {
            events.push(make_event(
                "vertex-skipped",
                &snapshot.run_id,
                Some(&node.id),
                (opts.clock)(),
                None,
                Some(if cancelled { "upstream-cancelled" } else { "upstream-failed" }),
                None,
                None,
                loop_frame,
                None,
                None,
            ));
            status.insert(node.id.clone(), VertexStatus::Skipped);
            continue;
        }

        if *shared.run_cancel_rx.borrow() {
            events.push(make_event(
                "vertex-cancelled",
                &snapshot.run_id,
                Some(&node.id),
                (opts.clock)(),
                None,
                None,
                None,
                None,
                loop_frame,
                None,
                None,
            ));
            status.insert(node.id.clone(), VertexStatus::Cancelled);
            cancelled = true;
            continue;
        }

        if join.run && (join.is_join || join.stand_in || !error_branches.is_empty() || !stand_ins.is_empty()) {
            let eff_inputs = seed_inputs.unwrap_or(&snapshot.inputs);
            if let Some(unmet) = unmet_prerequisite(
                node,
                &incoming,
                &join,
                &outputs,
                &status,
                &error_branches,
                &stand_ins,
                eff_inputs,
                loop_frame,
                &GatherScope::of(shared),
            ) {
                join = unmet;
                stand_ins.insert(node.id.clone());
            }
        }
        settle_join(&join, &mut error_branches, &mut stand_ins);
        if !join.run {
            events.push(make_event(
                "vertex-skipped",
                &snapshot.run_id,
                Some(&node.id),
                (opts.clock)(),
                None,
                Some(join.reason.unwrap_or("conditional-branch-not-taken")),
                None,
                None,
                loop_frame,
                None,
                None,
            ));
            if runs_here || !status.contains_key(&node.id) {
                status.insert(node.id.clone(), VertexStatus::Skipped);
            }
            continue;
        }

        ran.insert(node.id.clone());
        let ran_in_loop: Option<Arc<Mutex<HashSet<String>>>> = if node.component_id == "core.loop" {
            Some(Arc::new(Mutex::new(HashSet::new())))
        } else {
            None
        };

        events.push(make_event(
            "vertex-started",
            &snapshot.run_id,
            Some(&node.id),
            (opts.clock)(),
            None,
            None,
            None,
            None,
            loop_frame,
            None,
            None,
        ));

        let policy = parse_error_policy(&node.data);
        let max_attempts = if policy.retry_on_fail { policy.max_tries } else { 1 };
        let step_timeout_ms = if is_deadline_exempt(&node.component_id) {
            None
        } else {
            node.data
                .get("stepTimeoutMs")
                .and_then(|v| v.as_u64())
                .or(opts.step_timeout_ms)
                .or_else(|| Some(resolve_max_vertex_timeout_ms()))
        };

        let mut final_res: Result<BTreeMap<String, RawJson>, NodeError> = Err(NodeError::plain("uninitialized"));
        let mut resolved_inputs_for_audit: Option<(serde_json::Value, Option<MemoryLease>)> = None;
        let mut step_span = telemetry::Span::default();
        for attempt in 1..=max_attempts {
            // Derive attempt-scoped cancellation (run cancel OR per-step deadline).
            let (step_tx, step_rx) = watch::channel(*shared.run_cancel_rx.borrow());
            let mut rrx = shared.run_cancel_rx.clone();
            let _run_bridge = AbortOnDrop(Some({
                let stx = step_tx.clone();
                tokio::spawn(async move {
                    while !*rrx.borrow() {
                        if rrx.changed().await.is_err() {
                            return;
                        }
                    }
                    let _ = stx.send(true);
                })
            }));
            let step_timed_out = Arc::new(AtomicBool::new(false));
            let _step_timer = AbortOnDrop(step_timeout_ms.map(|ms| {
                let stx = step_tx.clone();
                let flag = Arc::clone(&step_timed_out);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    flag.store(true, Ordering::SeqCst);
                    let _ = stx.send(true);
                })
            }));

            let mut sub_events = EventSink::new_with_callback(opts.collect_events, opts.event_callback.clone());
            let eff_inputs = seed_inputs.unwrap_or(&snapshot.inputs);
            let gathered_res = gather_inputs_for_vertex(
                node,
                &incoming,
                &outputs,
                &status,
                eff_inputs,
                loop_frame,
                &GatherScope::of(shared),
            )
            .and_then(GatheredInputs::unless_refused);
            let (res, scope_pair, attempt_inputs_for_audit) = match gathered_res {
                Err(ge) => (Err(ge.err), None, None),
                Ok(gathered) => {
                    if !step_span.is_open() {
                        step_span = telemetry::step_span(&node.id);
                    }
                    let step_safety = node_repeat_safety(node, &gathered.inputs);
                    let (step_scope, scope_guard) = shared.effect_scope.begin_step(&node.id, step_safety);
                    let scope_for_check = Arc::clone(&step_scope);
                    let scoped_shared = SharedRunCtx {
                        snapshot: shared.snapshot,
                        prepared_replies: shared.prepared_replies,
                        opts: shared.opts,
                        witness: shared.witness,
                        attempt_counters: shared.attempt_counters,
                        secret_set: shared.secret_set,
                        made_again: shared.made_again,
                        run_started_at: shared.run_started_at.clone(),
                        run_cancel_rx: shared.run_cancel_rx.clone(),
                        budget_run_id: shared.budget_run_id,
                        recorded_artifacts: Arc::clone(&shared.recorded_artifacts),
                        r2c_state: Arc::clone(&shared.r2c_state),
                        live_secrets: Arc::clone(&shared.live_secrets),
                        failures: Arc::clone(&shared.failures),
                        unsafe_steps: Arc::clone(&shared.unsafe_steps),
                        masked_seeds: Arc::clone(&shared.masked_seeds),
                        reduced_outputs: Arc::clone(&shared.reduced_outputs),
                        taken_over: Arc::clone(&shared.taken_over),
                        effect_scope: step_scope,
                        kept: shared.kept.clone(),
                    };
                    let r = step_span.around(race_run_node(
                        Box::pin(run_node(
                            &scoped_shared,
                            scope_graph,
                            ran_in_loop.as_ref(),
                            &error_branches,
                            &stand_ins,
                            node,
                            &incoming,
                            &outputs,
                            &status,
                            &gathered,
                            &mut sub_events,
                            loop_frame,
                            loop_depth,
                            step_rx,
                            Arc::clone(&step_timed_out),
                        )),
                        &step_tx,
                        &shared.run_cancel_rx,
                        &step_timed_out,
                        step_timeout_ms,
                        &node.id,
                    ))
                    .await;
                    // Check kept-results inside the attempt so exceeding RUN_KEPT_RESULTS_MAX_MB
                    // goes through the normal error path (error policy / error branch, no retry).
                    let r = match r {
                        Ok(out_map) => {
                            if let Err(kerr) = shared.kept.try_add(&node.id, &out_map) {
                                Err(kerr)
                            } else {
                                Ok(out_map)
                            }
                        }
                        Err(e) => Err(e),
                    };
                    // R1h.5: Never clone `gathered.inputs`; move it ONLY when an audit sink exists,
                    // and account its retained bytes in the run's MemoryBudget until post_payload finishes.
                    let inputs_for_audit = if opts.vertex_payload_sink.is_some() {
                        let lease = opts.memory_budget.as_ref().and_then(|b| {
                            b.try_alloc(shared.budget_run_id, estimate_json_bytes(&gathered.inputs)).ok()
                        });
                        Some((gathered.inputs, lease))
                    } else {
                        None
                    };
                    (r, Some((scope_for_check, scope_guard)), inputs_for_audit)
                }
            };
            resolved_inputs_for_audit = attempt_inputs_for_audit;

            drop(_run_bridge);
            drop(_step_timer);

            if opts.collect_events {
                if let Some(outer_frame) = loop_frame {
                    for ev in &mut sub_events.events {
                        tag_event_with_outer_frame(ev, outer_frame);
                    }
                }
            }
            events.extend(sub_events);

            if let Some(ref ril) = ran_in_loop {
                let ids = ril.lock().expect("ran_in_loop lock").clone();
                ran_in_items.insert(node.id.clone(), ids);
            }

            match res {
                Ok(out_map) => {
                    if let Some((_sc, guard)) = scope_pair {
                        guard.finish_ok();
                    }
                    final_res = Ok(out_map);
                    break;
                }
                Err(mut err) => {
                    if let Some((sc, guard)) = scope_pair {
                        finalize_step_error(
                            &sc,
                            guard,
                            &mut err,
                            step_timed_out.load(Ordering::SeqCst),
                            *shared.run_cancel_rx.borrow(),
                            &node.id,
                            step_timeout_ms,
                        );
                    } else if *shared.run_cancel_rx.borrow() || err.cancelled {
                        err = NodeError::cancelled();
                    } else if step_timed_out.load(Ordering::SeqCst) {
                        err = NodeError::timeout(
                            format!("Step '{}' timed out after {}ms", node.id, step_timeout_ms.unwrap_or(0)),
                            false,
                        );
                    }
                    if err.taken_over || err.cancelled {
                        final_res = Err(err);
                        break;
                    }

                    let eligible = is_vertex_retry_eligible(err.repeat_unsafe, Some(&err.code), err.error_kind);
                    if eligible && attempt < max_attempts {
                        let summary = error_summary_of(&err, shared.secret_set);
                        events.push(make_event(
                            "vertex-retrying",
                            &snapshot.run_id,
                            Some(&node.id),
                            (opts.clock)(),
                            None,
                            None,
                            None,
                            Some(summary),
                            loop_frame,
                            Some(attempt),
                            Some(max_attempts),
                        ));
                        if policy.wait_between_tries_ms > 0 {
                            let mut w_rx = shared.run_cancel_rx.clone();
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_millis(policy.wait_between_tries_ms)) => {}
                                _ = wait_cancelled(&w_rx) => {
                                    final_res = Err(NodeError::cancelled());
                                    break;
                                }
                            }
                            let _ = &mut w_rx;
                        }
                    } else {
                        final_res = Err(err);
                        break;
                    }
                }
            }
        }
        end_step_span(step_span, &final_res);

        match final_res {
            Ok(out_map) => {
                let is_halt = node.component_id == "core.halt";
                let is_flow_return = node.component_id == "core.flow_return";
                if is_halt {
                    let reason_opt = out_map
                        .get("__reason")
                        .and_then(|v| v.decode_string())
                        .filter(|s| !s.is_empty())
                        .map(|s| redact_secrets(&s, shared.secret_set));
                    halt_reason = reason_opt.clone();
                    halt_vertex_id = Some(node.id.clone());
                    let reached_via_error = incoming
                        .iter()
                        .any(|e| (e.is_error_edge() && status.get(&e.source) == Some(&VertexStatus::FailedHandled))
                            || error_branches.get(&e.source) == Some(&true));
                    if is_outer {
                        if let Some(ref sink) = opts.vertex_payload_sink {
                            let sec_snap = shared.live_secrets.lock().expect("live secrets lock").snapshot();
                            let (in_val, _in_lease) = resolved_inputs_for_audit
                                .unwrap_or_else(|| (serde_json::json!({}), None));
                            sink.post_payload(crate::runtime_services::VertexPayloadRecord {
                                vertex_id: node.id.clone(),
                                iteration_index: loop_frame.map(|f| f.iteration_index as u32),
                                loop_iteration_path: loop_frame.map(|f| f.loop_iteration_path.clone()),
                                input_payload: Some(prepare_audit_payload(in_val, &sec_snap)),
                                output_payload: Some(serde_json::json!({})),
                                already_redacted: true,
                            }).await;
                        }
                    }
                    mirror_live_output(opts, scope_graph.scope().is_none(), &node.id, &BTreeMap::new());
                    outputs.insert(node.id.clone(), BTreeMap::new());
                    status.insert(node.id.clone(), VertexStatus::Built);
                    let mut built_ev = make_event(
                        "vertex-built",
                        &snapshot.run_id,
                        Some(&node.id),
                        (opts.clock)(),
                        None,
                        None,
                        None,
                        None,
                        loop_frame,
                        None,
                        None,
                    );
                    built_ev.output_summary = Some(OutputSummary { keys: Vec::new(), size: 2 });
                    attach_vertex_usage(&mut built_ev, &node.id, &node.component_id, &shared.r2c_state);
                    events.push(built_ev);
                    if reached_via_error {
                        let msg: String = match reason_opt {
                            Some(r) => format!("Run halted: {r}").chars().take(500).collect(),
                            None => format!("Run halted by '{}'", node.id),
                        };
                        if is_outer {
                            shared.failures.lock().expect("failures lock").push(VertexFailure {
                                vertex_id: node.id.clone(),
                                component_type: node.component_id.clone(),
                                error_type: "Halt".to_string(),
                                code: None,
                                message: msg.clone(),
                                retryable: false,
                                user_message: None,
                                handled: false,
                                retry_after_ms: None,
                            });
                        }
                        failed = true;
                        first_unhandled_error = Some(msg.clone());
                        first_error_summary = Some(ErrorSummary {
                            error_type: "Halt".to_string(),
                            code: None,
                            message: msg,
                            retryable: false,
                            user_message: None,
                        });
                        first_error_retry_after_ms = None;
                    }
                    halt = true;
                } else {
                    let saved = saved_outputs(snapshot, &node.id, &out_map);
                    let sec_snap = if is_outer || opts.vertex_payload_sink.is_some() {
                        Some(shared.live_secrets.lock().expect("live secrets lock").snapshot())
                    } else {
                        None
                    };
                    let mut was_reduced = false;
                    let mut audit_out_json = if opts.vertex_payload_sink.is_some() {
                        Some(serde_json::Map::with_capacity(out_map.len()))
                    } else {
                        None
                    };
                    if let Some(ref snap) = sec_snap {
                        if !snap.is_empty() || audit_out_json.is_some() {
                            for (hk, hv) in saved.iter() {
                                let red = redact_output_value(hv, snap);
                                if is_outer && !was_reduced && red.as_str() != hv.as_str() {
                                    was_reduced = true;
                                }
                                if let Some(ref mut m) = audit_out_json {
                                    if let Ok(v) = crate::raw_json::parse_json_value_bounded(
                                        red.as_str(),
                                        opts.max_json_depth,
                                    ) {
                                        m.insert(hk.clone(), v);
                                    }
                                }
                            }
                        }
                    }
                    if is_outer && was_reduced {
                        record_reduced_output(&shared.reduced_outputs, &node.id);
                    }
                    mirror_live_output(opts, scope_graph.scope().is_none(), &node.id, &saved);
                    outputs.insert(node.id.clone(), out_map.clone());
                    status.insert(node.id.clone(), VertexStatus::Built);
                    let omit_null_result = node.component_id == "core.json-transform"
                        && node.data.get("operation").and_then(|v| v.as_str()) == Some("select");
                    let summary_obj = summarize_output(&node.component_id, &saved, sec_snap.as_deref(), omit_null_result);
                    if is_outer {
                        if let Some(ref sink) = opts.vertex_payload_sink {
                            let snap = sec_snap.expect("snapshot built when sink is present");
                            let (in_val, _in_lease) = resolved_inputs_for_audit
                                .unwrap_or_else(|| (serde_json::json!({}), None));
                            let out_json = audit_out_json.unwrap_or_default();
                            sink.post_payload(crate::runtime_services::VertexPayloadRecord {
                                vertex_id: node.id.clone(),
                                iteration_index: loop_frame.map(|f| f.iteration_index as u32),
                                loop_iteration_path: loop_frame.map(|f| f.loop_iteration_path.clone()),
                                input_payload: Some(prepare_audit_payload(in_val, &snap)),
                                output_payload: Some(prepare_audit_payload(
                                    serde_json::Value::Object(out_json),
                                    &snap,
                                )),
                                already_redacted: true,
                            }).await;
                        }
                    }
                    let mut built_ev = make_event(
                        "vertex-built",
                        &snapshot.run_id,
                        Some(&node.id),
                        (opts.clock)(),
                        None,
                        None,
                        None,
                        None,
                        loop_frame,
                        None,
                        None,
                    );
                    built_ev.output_summary = Some(summary_obj);
                    attach_vertex_usage(&mut built_ev, &node.id, &node.component_id, &shared.r2c_state);
                    events.push(built_ev);
                    if is_flow_return {
                        halt_vertex_id = Some(node.id.clone());
                        halt = true;
                    }
                }
            }
            Err(err) => {
                if err.taken_over {
                    shared.taken_over.store(true, Ordering::SeqCst);
                    cancelled = true;
                    continue;
                }
                if err.cancelled {
                    status.insert(node.id.clone(), VertexStatus::Cancelled);
                    cancelled = true;
                    let mut cancel_ev = make_event(
                        "vertex-cancelled",
                        &snapshot.run_id,
                        Some(&node.id),
                        (opts.clock)(),
                        None,
                        None,
                        None,
                        None,
                        loop_frame,
                        None,
                        None,
                    );
                    attach_vertex_usage(&mut cancel_ev, &node.id, &node.component_id, &shared.r2c_state);
                    events.push(cancel_ev);
                    continue;
                }
                if is_outer && err.repeat_unsafe {
                    shared.unsafe_steps.lock().expect("unsafe steps lock").insert(node.id.clone());
                }
                let has_error_consumer = snapshot
                    .edges
                    .iter()
                    .any(|e| e.source == node.id && e.is_error_edge() && scope_set.contains(e.target.as_str()));
                let handled = has_error_consumer || policy.continue_on_error;
                let err = wrap_component_thrown_error(&node.component_id, &node.id, err);
                let sec_snap = shared.live_secrets.lock().expect("live secrets lock").snapshot();
                let summary = error_summary_of_compiled(&err, &sec_snap);
                let vf = VertexFailure {
                    vertex_id: node.id.clone(),
                    component_type: node.component_id.clone(),
                    error_type: summary.error_type.clone(),
                    code: summary.code.clone(),
                    message: summary.message.clone(),
                    retryable: err.retryable,
                    user_message: summary.user_message.clone(),
                    handled,
                    retry_after_ms: err.retry_after_ms,
                };
                scope_failures.push(vf.clone());
                if is_outer {
                    shared.failures.lock().expect("failures lock").push(vf);
                    if let Some(ref sink) = opts.vertex_payload_sink {
                        let (in_val, _in_lease) = resolved_inputs_for_audit
                            .unwrap_or_else(|| (serde_json::json!({}), None));
                        sink.post_payload(crate::runtime_services::VertexPayloadRecord {
                            vertex_id: node.id.clone(),
                            iteration_index: loop_frame.map(|f| f.iteration_index as u32),
                            loop_iteration_path: loop_frame.map(|f| f.loop_iteration_path.clone()),
                            input_payload: Some(prepare_audit_payload(in_val, &sec_snap)),
                            output_payload: None,
                            already_redacted: true,
                        }).await;
                    }
                }
                if handled {
                    let packaged = package_error_json(&node.id, &node.component_id, &err, &(opts.clock)(), shared.secret_set);
                    let mut out_map = BTreeMap::new();
                    out_map.insert(ERROR_OUTPUT_HANDLE.to_string(), packaged);
                    mirror_live_output(opts, scope_graph.scope().is_none(), &node.id, &out_map);
                    outputs.insert(node.id.clone(), out_map);
                    status.insert(node.id.clone(), VertexStatus::FailedHandled);
                    let mut fh_ev = make_event(
                        "vertex-failed-handled",
                        &snapshot.run_id,
                        Some(&node.id),
                        (opts.clock)(),
                        None,
                        None,
                        None,
                        Some(summary),
                        loop_frame,
                        None,
                        None,
                    );
                    attach_vertex_usage(&mut fh_ev, &node.id, &node.component_id, &shared.r2c_state);
                    events.push(fh_ev);
                } else {
                    status.insert(node.id.clone(), VertexStatus::Failed);
                    failed = true;
                    halt = true;
                    if first_unhandled_error.is_none() {
                        first_unhandled_error = Some(summary.message.clone());
                        first_error_summary = Some(summary.clone());
                        first_error_retry_after_ms = err.retry_after_ms;
                    }
                    let mut fail_ev = make_event(
                        "vertex-failed",
                        &snapshot.run_id,
                        Some(&node.id),
                        (opts.clock)(),
                        None,
                        None,
                        None,
                        Some(summary),
                        loop_frame,
                        None,
                        None,
                    );
                    attach_vertex_usage(&mut fail_ev, &node.id, &node.component_id, &shared.r2c_state);
                    events.push(fail_ev);
                }
            }
        }
    }

    let mut all_ran = ran;
    for ids in ran_in_items.into_values() {
        all_ran.extend(ids);
    }

    if !halt && !cancelled {
        if let Some(unseen) = scope_failures.iter().find(|f| {
            !parse_error_policy(&node_map[f.vertex_id.as_str()].data).continue_on_error
                && scope_graph.is_failure_unseen(&f.vertex_id, &all_ran)
        }) {
            failed = true;
            if first_unhandled_error.is_none() {
                first_unhandled_error = Some(unseen.message.clone());
                first_error_summary = Some(ErrorSummary {
                    error_type: unseen.error_type.clone(),
                    code: unseen.code.clone(),
                    message: unseen.message.clone(),
                    retryable: unseen.retryable,
                    user_message: unseen.user_message.clone(),
                });
                first_error_retry_after_ms = unseen.retry_after_ms;
            }
        }
    }

    ScopeOutcome {
        outputs,
        hashes,
        first_unhandled_error,
        first_error_summary,
        first_error_retry_after_ms,
        failed,
        cancelled,
        halt_vertex_id,
        halt_reason,
        ran: all_ran,
    }
    })
}

const COOPERATIVE_CANCEL_GRACE_MS: u64 = 200;

/// Race `fut` against a per-step deadline and run-level cancellation, giving cooperative steps
/// a short grace window after signaling `step_tx` to flush billing usage / error content blocks
/// before force-dropping a step that ignores `step_rx`.
/// An error of the step itself counts as `ENGINE_VERTEX_FAILED`, as in Node.
fn end_step_span(span: telemetry::Span, result: &Result<BTreeMap<String, RawJson>, NodeError>) {
    if let Err(error) = result {
        span.fail(match &*error.code {
            _ if error.cancelled => "AbortError",
            code if code.starts_with("ENGINE_") => code,
            _ => "ENGINE_VERTEX_FAILED",
        });
    }
}

async fn race_run_node<F>(
    fut: F,
    step_tx: &watch::Sender<bool>,
    run_cancel_rx: &watch::Receiver<bool>,
    step_timed_out: &Arc<AtomicBool>,
    step_timeout_ms: Option<u64>,
    node_id: &str,
) -> Result<BTreeMap<String, RawJson>, NodeError>
where
    F: std::future::Future<Output = Result<BTreeMap<String, RawJson>, NodeError>>,
{
    tokio::pin!(fut);
    tokio::select! {
        r = &mut fut => r,
        _ = async {
            match step_timeout_ms {
                Some(ms) => tokio::time::sleep(Duration::from_millis(ms)).await,
                None => std::future::pending::<()>().await,
            }
        } => {
            step_timed_out.store(true, Ordering::SeqCst);
            let _ = step_tx.send(true);
            match tokio::time::timeout(Duration::from_millis(COOPERATIVE_CANCEL_GRACE_MS), &mut fut).await {
                Ok(r) => r,
                Err(_) => Err(NodeError::timeout(
                    format!("Step '{node_id}' timed out after {}ms", step_timeout_ms.unwrap_or(0)),
                    false,
                )),
            }
        }
        _ = wait_cancelled(run_cancel_rx) => {
            let _ = step_tx.send(true);
            match tokio::time::timeout(Duration::from_millis(COOPERATIVE_CANCEL_GRACE_MS), &mut fut).await {
                Ok(r) => r,
                Err(_) => Err(NodeError::cancelled()),
            }
        }
    }
}

/// Optional parallel DAG scheduler (`--parallel-branches`): executes independent ready vertices
/// concurrently and cancels in-flight siblings on first unhandled failure or Halt.
async fn execute_scope_parallel(
    shared: &SharedRunCtx<'_>,
    scope_graph: &ScopeGraph,
    base_outputs: &BTreeMap<String, BTreeMap<String, RawJson>>,
    base_status: &HashMap<String, VertexStatus>,
    base_error_branches: &HashMap<String, bool>,
    base_stand_ins: &HashSet<String>,
    seed_inputs: Option<&HashMap<String, serde_json::Value>>,
    events: &mut EventSink,
    loop_depth: usize,
) -> ScopeOutcome {
    let snapshot = shared.snapshot;
    let opts = shared.opts;
    let scope_node_ids = scope_graph.vertices();
    let scope_set: HashSet<&str> = scope_node_ids.iter().map(String::as_str).collect();
    let node_map: HashMap<&str, &SnapshotNode> = snapshot
        .nodes
        .iter()
        .filter(|n| scope_set.contains(n.id.as_str()))
        .map(|n| (n.id.as_str(), n))
        .collect();

    if let Err(msg) = scope_graph.topological_order(&snapshot.edges) {
        shared.failures.lock().expect("failures lock").push(VertexFailure {
            vertex_id: String::new(),
            component_type: "engine".to_string(),
            error_type: "EngineError".to_string(),
            code: Some("ENGINE_CYCLE_DETECTED".to_string()),
            message: msg.clone(),
            retryable: false,
            user_message: None,
            handled: false,
            retry_after_ms: None,
        });
        return ScopeOutcome {
            outputs: base_outputs.clone(),
            hashes: BTreeMap::new(),
            first_unhandled_error: Some(msg.clone()),
            first_error_summary: Some(ErrorSummary {
                error_type: "EngineError".to_string(),
                code: Some("ENGINE_CYCLE_DETECTED".to_string()),
                message: msg,
                retryable: false,
                user_message: None,
            }),
            first_error_retry_after_ms: None,
            failed: true,
            cancelled: false,
            halt_vertex_id: None,
            halt_reason: None,
            ran: HashSet::new(),
        };
    }

    let success_joins = compute_success_joins(scope_graph, &node_map, &snapshot.edges);
    let mut outputs = base_outputs.clone();
    let mut status = base_status.clone();
    let mut hashes = BTreeMap::new();
    let mut error_branches: HashMap<String, bool> = base_error_branches.clone();
    let mut stand_ins: HashSet<String> = base_stand_ins.clone();
    let mut scope_failures: Vec<VertexFailure> = Vec::new();
    let mut late: HashSet<String> = HashSet::new();
    let mut ran: HashSet<String> = HashSet::new();
    let mut ran_in_items: HashMap<String, HashSet<String>> = HashMap::new();
    let mut remaining: Vec<String> = scope_node_ids.to_vec();
    let mut in_flight: JoinSet<(String, Result<BTreeMap<String, RawJson>, NodeError>, EventSink, Option<(serde_json::Value, Option<MemoryLease>)>, Option<Arc<Mutex<HashSet<String>>>>)> = JoinSet::new();
    let (branch_cancel_tx, branch_cancel_rx) = watch::channel(*shared.run_cancel_rx.borrow());

    let mut rrx = shared.run_cancel_rx.clone();
    let btx = branch_cancel_tx.clone();
    let _bridge = AbortOnDrop(Some(tokio::spawn(async move {
        while !*rrx.borrow() {
            if rrx.changed().await.is_err() {
                return;
            }
        }
        let _ = btx.send(true);
    })));

    let mut failed = false;
    let mut cancelled = false;
    let mut halt = false;
    let mut first_err: Option<String> = None;
    let mut first_sum: Option<ErrorSummary> = None;
    let mut first_retry_after: Option<u64> = None;

    for n in &snapshot.nodes {
        if scope_set.contains(n.id.as_str()) {
            let edge_refs: Vec<IncomingEdgeRef> = snapshot
                .edges
                .iter()
                .filter(|e| e.target == n.id)
                .map(|e| IncomingEdgeRef {
                    from_vertex_id: e.source.clone(),
                    from_output_name: e.source_handle.clone(),
                    to_input_name: e.target_handle.clone(),
                })
                .collect();
            let ver_str = match &n.component_version {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            if let Ok(dj) = RawJson::from_string(n.data.to_string(), opts.max_json_depth.max(600)) {
                if let Ok(h) = compute_vertex_config_hash(&n.component_id, &ver_str, &dj, &edge_refs) {
                    hashes.insert(n.id.clone(), h);
                }
            }
        }
    }

    while !remaining.is_empty() || !in_flight.is_empty() {
        // Dispatch all ready vertices in parallel.
        let mut still_remaining = Vec::new();
        for nid in remaining.drain(..) {
            let node = node_map[nid.as_str()];
            let runs_here = scope_graph.runs_here(&nid);
            let incoming_indices: Vec<usize> = if late.is_empty() {
                scope_graph.incoming_edge_indices(&nid).to_vec()
            } else {
                scope_graph.incoming_edge_indices_with_extra(&nid, |e| {
                    late.contains(&e.from)
                        && edge_carries_value(&snapshot.edges[e.edge_idx], &outputs, &status)
                })
            };
            let incoming: Vec<&SnapshotEdge> = incoming_indices
                .iter()
                .map(|&idx| &snapshot.edges[idx])
                .filter(|e| scope_set.contains(e.source.as_str()) || base_status.contains_key(&e.source))
                .collect();
            let mut deps_ready = incoming.iter().all(|e| status.contains_key(&e.source));
            if deps_ready && node.component_id == "core.loop" {
                deps_ready = scope_graph
                    .sources_of(&nid)
                    .iter()
                    .all(|src| !scope_set.contains(src.as_str()) || status.contains_key(src));
            }
            if deps_ready && !runs_here {
                // Wait for every enclosing loop in this scope to finish so `ran_in_items` is complete.
                let loops_running_nid: Vec<&str> = scope_graph
                    .loop_pairs()
                    .iter()
                    .map(|lp| lp.loop_id.as_str())
                    .filter(|lid| scope_graph.body_of(lid).is_some_and(|b| b.contains(&nid)))
                    .collect();
                deps_ready = loops_running_nid.iter().all(|lid| status.contains_key(*lid));
            }
            if !deps_ready {
                still_remaining.push(nid);
                continue;
            }
            let mut join = resolve_join(&incoming, &outputs, &status, &error_branches, &stand_ins, success_joins.contains(&nid));
            let starts_late = !runs_here && {
                let is_due = !ran_in_items.values().any(|ids| ids.contains(&nid));
                incoming.iter().any(|e| {
                    edge_carries_value(e, &outputs, &status)
                        && ((late.contains(&e.source) && scope_graph.is_beside_loops(e, &late))
                            || (is_due
                                && (e.is_error_edge() || error_branches.get(&e.source) == Some(&true))
                                && (late.contains(&e.source) || scope_graph.is_from_outside_loops(e))))
                })
            };
            if !runs_here && !starts_late {
                let as_wired = if status.contains_key(&nid) {
                    None
                } else {
                    let all_in: Vec<&SnapshotEdge> = scope_graph
                        .all_incoming_edge_indices(&nid)
                        .into_iter()
                        .map(|idx| &snapshot.edges[idx])
                        .filter(|e| scope_set.contains(e.source.as_str()) || base_status.contains_key(&e.source))
                        .collect();
                    Some(resolve_join(&all_in, &outputs, &status, &error_branches, &stand_ins, success_joins.contains(&nid)))
                };
                join = match as_wired {
                    Some(j) if j.error_branch == Some(false) => j,
                    _ => JoinDecision {
                        run: false,
                        reason: Some("conditional-branch-not-taken"),
                        error_branch: None,
                        is_join: false,
                        error_fired: false,
                        stand_in: false,
                    },
                };
            }
            if !runs_here && join.run {
                late.insert(nid.clone());
            }
            if halt || cancelled || *shared.run_cancel_rx.borrow() {
                let r = if cancelled || *shared.run_cancel_rx.borrow() {
                    cancelled = true;
                    "upstream-cancelled"
                } else {
                    "upstream-failed"
                };
                status.insert(nid.clone(), VertexStatus::Skipped);
                events.push(make_event("vertex-skipped", &snapshot.run_id, Some(&nid), (opts.clock)(), None, Some(r), None, None, None, None, None));
                continue;
            }
            if join.run && (join.is_join || join.stand_in || !error_branches.is_empty() || !stand_ins.is_empty()) {
                let eff_inputs = seed_inputs.unwrap_or(&snapshot.inputs);
                if let Some(unmet) = unmet_prerequisite(
                    node,
                    &incoming,
                    &join,
                    &outputs,
                    &status,
                    &error_branches,
                    &stand_ins,
                    eff_inputs,
                    None,
                    &GatherScope::of(shared),
                ) {
                    join = unmet;
                    stand_ins.insert(nid.clone());
                }
            }
            if let Some(eb) = join.error_branch {
                error_branches.insert(nid.clone(), eb);
            }
            if join.stand_in || incoming.iter().any(|e| stand_ins.contains(&e.source)) {
                stand_ins.insert(nid.clone());
            }
            if !join.run {
                if runs_here || !status.contains_key(&nid) {
                    status.insert(nid.clone(), VertexStatus::Skipped);
                }
                events.push(make_event("vertex-skipped", &snapshot.run_id, Some(&nid), (opts.clock)(), None, Some(join.reason.unwrap_or("conditional-branch-not-taken")), None, None, None, None, None));
                continue;
            }
            ran.insert(nid.clone());
            let ran_in_loop_c: Option<Arc<Mutex<HashSet<String>>>> = if node.component_id == "core.loop" {
                Some(Arc::new(Mutex::new(HashSet::new())))
            } else {
                None
            };
            events.push(make_event("vertex-started", &snapshot.run_id, Some(&nid), (opts.clock)(), None, None, None, None, None, None, None));

            // Spawn vertex execution concurrently on a cloned snapshot/outputs view.
            let node_c = node.clone();
            let sg_c = scope_graph.clone();
            let ril_c = ran_in_loop_c.clone();
            let inc_c: Vec<SnapshotEdge> = incoming.into_iter().cloned().collect();
            let snap_c = snapshot.clone();
            let out_c = outputs.clone();
            let stat_c = status.clone();
            let rep_c = shared.prepared_replies.clone();
            let witness_c = shared.witness.clone();
            let ac_c = Arc::clone(shared.attempt_counters);
            let crx_c = branch_cancel_rx.clone();
            let max_resp = opts.max_response_bytes;
            let max_depth = opts.max_json_depth;
            let allow_http = opts.allow_insecure_http;
            let allow_priv = opts.allow_private_ips;
            let ca = opts.extra_ca_cert_der.clone();
            let stall = opts.body_stall_timeout;
            let descs = opts.connector_descs.clone();
            let started = shared.run_started_at.clone();
            let collect = opts.collect_events;
            let step_to = opts.step_timeout_ms;
            let clock_c = Arc::clone(&opts.clock);
            let eb_c = error_branches.clone();
            let si_state_c = stand_ins.clone();
            let seed_in_c = seed_inputs.cloned();
            let secrets_list = snapshot.secrets.clone();
            let secret_set_c = shared.secret_set.clone();
            let mb_c = opts.memory_budget.clone();
            let org_c = opts.org_id.clone();
            let flow_c = opts.flow_id.clone();
            let sess_c = opts.session_id.clone();
            let dm_cap_c = opts.data_mapper_max_records;
            let kept_cap_c = opts.run_kept_results_max_mb;
            let ev_cb_c = opts.event_callback.clone();
            let art_store_c = opts.artifact_store.clone();
            let wg_c = opts.write_guard.clone();
            let cred_c = opts.credential_resolver.clone();
            let tier_c = opts.tier_model_resolver.clone();
            let breaker_c = opts.circuit_breaker.clone();
            let on_agent = opts.on_customer_agent;
            let schema_ms = opts.schema_validate_timeout_ms;
            let conv_c = opts.conversation_store.clone();
            let vp_c = opts.vertex_payload_sink.clone();
            let rl_c = opts.rate_limiter.clone();
            let sv_c = opts.secret_values_by_ref_id.clone();
            let si_c = opts.secret_inputs_by_component.clone();
            let actor_c = opts.actor_user_id.clone();
            let tf_c = opts.trigger_event_filters.clone();
            let bc_c = opts.budget_checker.clone();
            let cbc_c = opts.content_block_callback.clone();
            let lsc_c = opts.log_stream_callback.clone();
            let vlc_c = opts.vertex_log_callback.clone();
            let teo_c = opts.test_endpoint_overrides.clone();
            let tor_c = opts.test_origin_rewrites.clone();
            let rec_arts_c = Arc::clone(&shared.recorded_artifacts);
            let r2c_c = Arc::clone(&shared.r2c_state);
            let live_sec_c = Arc::clone(&shared.live_secrets);
            let fail_c = Arc::clone(&shared.failures);
            let unsafe_c = Arc::clone(&shared.unsafe_steps);
            let masked_c = Arc::clone(&shared.masked_seeds);
            let reduced_c = Arc::clone(&shared.reduced_outputs);
            let to_c = Arc::clone(&shared.taken_over);
            let scope_c = Arc::clone(&shared.effect_scope);
            let kept_c = shared.kept.clone();
            let brid_c = shared.budget_run_id;

            in_flight.spawn(telemetry::here().around(async move {
                let local_opts = EngineOptions {
                    on_customer_agent: on_agent,
                    schema_validate_timeout_ms: schema_ms,
                    max_json_depth: max_depth,
                    max_response_bytes: max_resp,
                    allow_insecure_http: allow_http,
                    allow_private_ips: allow_priv,
                    extra_ca_cert_der: ca,
                    body_stall_timeout: stall,
                    collect_events: collect,
                    clock: clock_c,
                    connector_descs: descs,
                    cancel_rx: Some(crx_c.clone()),
                    run_timeout_ms: None,
                    step_timeout_ms: step_to,
                    parallel_branches: false,
                    memory_budget: mb_c.clone(),
                    org_id: org_c,
                    flow_id: flow_c,
                    session_id: sess_c,
                    data_mapper_max_records: dm_cap_c,
                    run_kept_results_max_mb: kept_cap_c,
                    event_callback: ev_cb_c,
                    artifact_store: art_store_c,
                    write_guard: wg_c,
                    credential_resolver: cred_c,
                    tier_model_resolver: tier_c,
                    circuit_breaker: breaker_c,
                    budget_checker: bc_c,
                    content_block_callback: cbc_c,
                    log_stream_callback: lsc_c,
                    vertex_log_callback: vlc_c,
                    conversation_store: conv_c,
                    vertex_payload_sink: vp_c,
                    rate_limiter: rl_c,
                    secret_values_by_ref_id: sv_c,
                    secret_inputs_by_component: si_c,
                    actor_user_id: actor_c,
                    trigger_event_filters: tf_c,
                    run_secrets: None,
                    effect_scope: None,
                    live_outputs: None,
                    test_endpoint_overrides: teo_c,
                    test_origin_rewrites: tor_c,
                };
                let mut local_secrets = SecretTexts::default();
                for s in &secrets_list {
                    local_secrets.add_stored(s);
                }
                let local_shared = SharedRunCtx {
                    snapshot: &snap_c,
                    prepared_replies: &rep_c,
                    opts: &local_opts,
                    witness: &witness_c,
                    attempt_counters: &ac_c,
                    secret_set: &secret_set_c,
                    made_again: &HashSet::new(),
                    run_started_at: started,
                    run_cancel_rx: crx_c.clone(),
                    budget_run_id: brid_c,
                    recorded_artifacts: rec_arts_c,
                    r2c_state: r2c_c,
                    live_secrets: live_sec_c,
                    failures: fail_c,
                    unsafe_steps: unsafe_c,
                    masked_seeds: masked_c,
                    reduced_outputs: reduced_c,
                    taken_over: to_c,
                    effect_scope: scope_c,
                    kept: kept_c,
                };
                let inc_refs: Vec<&SnapshotEdge> = inc_c.iter().collect();
                let mut sub_ev = EventSink::new_with_budget(
                    collect,
                    mb_c.as_ref(),
                    brid_c,
                    local_opts.event_callback.clone(),
                );
                let policy = parse_error_policy(&node_c.data);
                let max_attempts = if policy.retry_on_fail { policy.max_tries } else { 1 };
                let step_timeout_ms = if is_deadline_exempt(&node_c.component_id) {
                    None
                } else {
                    node_c
                        .data
                        .get("stepTimeoutMs")
                        .and_then(|v| v.as_u64())
                        .or(local_opts.step_timeout_ms)
                        .or_else(|| Some(resolve_max_vertex_timeout_ms()))
                };
                let mut final_res: Result<BTreeMap<String, RawJson>, NodeError> = Err(NodeError::plain("uninitialized"));
                let mut resolved_in: Option<(serde_json::Value, Option<MemoryLease>)> = None;
                let eff_in = seed_in_c.as_ref().unwrap_or(&local_shared.snapshot.inputs);
                let mut step_span = telemetry::Span::default();
                for attempt in 1..=max_attempts {
                    let (step_tx, step_rx) = watch::channel(*local_shared.run_cancel_rx.borrow());
                    let mut rrx = local_shared.run_cancel_rx.clone();
                    let _run_bridge = AbortOnDrop(Some({
                        let stx = step_tx.clone();
                        tokio::spawn(async move {
                            while !*rrx.borrow() {
                                if rrx.changed().await.is_err() {
                                    return;
                                }
                            }
                            let _ = stx.send(true);
                        })
                    }));
                    let flag = Arc::new(AtomicBool::new(false));
                    let gathered_res = gather_inputs_for_vertex(
                        &node_c,
                        &inc_refs,
                        &out_c,
                        &stat_c,
                        eff_in,
                        None,
                        &GatherScope::of(&local_shared),
                    )
                    .and_then(GatheredInputs::unless_refused);
                    let (res, scope_pair, in_audit) = match gathered_res {
                        Err(ge) => (Err(ge.err), None, None),
                        Ok(gathered) => {
                            if !step_span.is_open() {
                                step_span = telemetry::step_span(&node_c.id);
                            }
                            let step_safety = node_repeat_safety(&node_c, &gathered.inputs);
                            let (b_scope, b_guard) = local_shared.effect_scope.begin_step(&node_c.id, step_safety);
                            let scope_for_check = Arc::clone(&b_scope);
                            let scoped_branch = SharedRunCtx {
                                snapshot: local_shared.snapshot,
                                prepared_replies: local_shared.prepared_replies,
                                opts: local_shared.opts,
                                witness: local_shared.witness,
                                attempt_counters: local_shared.attempt_counters,
                                secret_set: local_shared.secret_set,
                                made_again: local_shared.made_again,
                                run_started_at: local_shared.run_started_at.clone(),
                                run_cancel_rx: local_shared.run_cancel_rx.clone(),
                                budget_run_id: local_shared.budget_run_id,
                                recorded_artifacts: Arc::clone(&local_shared.recorded_artifacts),
                                r2c_state: Arc::clone(&local_shared.r2c_state),
                                live_secrets: Arc::clone(&local_shared.live_secrets),
                                failures: Arc::clone(&local_shared.failures),
                                unsafe_steps: Arc::clone(&local_shared.unsafe_steps),
                                masked_seeds: Arc::clone(&local_shared.masked_seeds),
                                reduced_outputs: Arc::clone(&local_shared.reduced_outputs),
                                taken_over: Arc::clone(&local_shared.taken_over),
                                effect_scope: b_scope,
                                kept: local_shared.kept.clone(),
                            };
                            let r = step_span.around(race_run_node(
                                Box::pin(run_node(
                                    &scoped_branch,
                                    &sg_c,
                                    ril_c.as_ref(),
                                    &eb_c,
                                    &si_state_c,
                                    &node_c,
                                    &inc_refs,
                                    &out_c,
                                    &stat_c,
                                    &gathered,
                                    &mut sub_ev,
                                    None,
                                    loop_depth,
                                    step_rx,
                                    Arc::clone(&flag),
                                )),
                                &step_tx,
                                &local_shared.run_cancel_rx,
                                &flag,
                                step_timeout_ms,
                                &node_c.id,
                            ))
                            .await;
                            let r = match r {
                                Ok(out_map) => {
                                    if let Err(kerr) = local_shared.kept.try_add(&node_c.id, &out_map) {
                                        Err(kerr)
                                    } else {
                                        Ok(out_map)
                                    }
                                }
                                Err(e) => Err(e),
                            };
                            let in_audit = if local_opts.vertex_payload_sink.is_some() {
                                let lease = mb_c.as_ref().and_then(|b| {
                                    b.try_alloc(brid_c, estimate_json_bytes(&gathered.inputs)).ok()
                                });
                                Some((gathered.inputs, lease))
                            } else {
                                None
                            };
                            (r, Some((scope_for_check, b_guard)), in_audit)
                        }
                    };
                    resolved_in = in_audit;
                    drop(_run_bridge);
                    match res {
                        Ok(out_map) => {
                            if let Some((_sc, b_guard)) = scope_pair {
                                b_guard.finish_ok();
                            }
                            final_res = Ok(out_map);
                            break;
                        }
                        Err(mut e) => {
                            if let Some((sc, b_guard)) = scope_pair {
                                finalize_step_error(
                                    &sc,
                                    b_guard,
                                    &mut e,
                                    flag.load(Ordering::SeqCst),
                                    *local_shared.run_cancel_rx.borrow(),
                                    &node_c.id,
                                    step_timeout_ms,
                                );
                            } else if *local_shared.run_cancel_rx.borrow() || e.cancelled {
                                e = NodeError::cancelled();
                            } else if flag.load(Ordering::SeqCst) {
                                e = NodeError::timeout(
                                    format!("Step '{}' timed out after {}ms", node_c.id, step_timeout_ms.unwrap_or(0)),
                                    false,
                                );
                            }
                            if e.taken_over || e.cancelled {
                                final_res = Err(e);
                                break;
                            }
                            let eligible = is_vertex_retry_eligible(e.repeat_unsafe, Some(&e.code), e.error_kind);
                            if eligible && attempt < max_attempts {
                                let summary = error_summary_of(&e, local_shared.secret_set);
                                sub_ev.push(make_event(
                                    "vertex-retrying",
                                    &local_shared.snapshot.run_id,
                                    Some(&node_c.id),
                                    (local_opts.clock)(),
                                    None,
                                    None,
                                    None,
                                    Some(summary),
                                    None,
                                    Some(attempt),
                                    Some(max_attempts),
                                ));
                                if policy.wait_between_tries_ms > 0 {
                                    let w_rx = local_shared.run_cancel_rx.clone();
                                    tokio::select! {
                                        _ = tokio::time::sleep(Duration::from_millis(policy.wait_between_tries_ms)) => {}
                                        _ = wait_cancelled(&w_rx) => {
                                            final_res = Err(NodeError::cancelled());
                                            break;
                                        }
                                    }
                                }
                            } else {
                                final_res = Err(e);
                                break;
                            }
                        }
                    }
                }
                end_step_span(step_span, &final_res);
                (nid, final_res, sub_ev, resolved_in, ril_c)
            }));
        }
        remaining = still_remaining;

        if in_flight.is_empty() {
            if !remaining.is_empty() {
                for nid in remaining.drain(..) {
                    status.insert(nid.clone(), VertexStatus::Skipped);
                    events.push(make_event("vertex-skipped", &snapshot.run_id, Some(&nid), (opts.clock)(), None, Some("upstream-failed"), None, None, None, None, None));
                }
            }
            break;
        }
        match in_flight.join_next().await {
            None => {}
            Some(Err(join_err)) => {
                let msg = if join_err.is_panic() {
                    "parallel branch panicked during execution".to_string()
                } else {
                    format!("parallel branch aborted: {join_err}")
                };
                failed = true;
                halt = true;
                let _ = branch_cancel_tx.send(true);
                let summary = ErrorSummary {
                    error_type: "PanicError".to_string(),
                    code: Some("ENGINE_VERTEX_FAILED".to_string()),
                    message: msg.clone(),
                    retryable: false,
                    user_message: Some(msg.clone()),
                };
                shared.failures.lock().expect("failures lock").push(VertexFailure {
                    vertex_id: String::new(),
                    component_type: "engine".to_string(),
                    error_type: summary.error_type.clone(),
                    code: summary.code.clone(),
                    message: msg.clone(),
                    retryable: false,
                    user_message: Some(msg.clone()),
                    handled: false,
                    retry_after_ms: None,
                });
                if first_err.is_none() {
                    first_err = Some(msg);
                    first_sum = Some(summary);
                    first_retry_after = None;
                }
            }
            Some(Ok((nid, res, sub_ev, resolved_in, ril_opt))) => {
            if let Some(ril) = ril_opt {
                ran_in_items.insert(nid.clone(), ril.lock().expect("ran_in_loop lock").clone());
            }
            events.extend(sub_ev);
            match res {
                Ok(out_map) => {
                    let saved = saved_outputs(snapshot, &nid, &out_map);
                    let sec_snap = shared.live_secrets.lock().expect("live secrets lock").snapshot();
                    let mut was_reduced = false;
                    let mut audit_out_json = if opts.vertex_payload_sink.is_some() {
                        Some(serde_json::Map::with_capacity(out_map.len()))
                    } else {
                        None
                    };
                    if !sec_snap.is_empty() || audit_out_json.is_some() {
                        for (hk, hv) in saved.iter() {
                            let red = redact_output_value(hv, &sec_snap);
                            if !was_reduced && red.as_str() != hv.as_str() {
                                was_reduced = true;
                            }
                            if let Some(ref mut m) = audit_out_json {
                                if let Ok(v) = crate::raw_json::parse_json_value_bounded(
                                    red.as_str(),
                                    opts.max_json_depth,
                                ) {
                                    m.insert(hk.clone(), v);
                                }
                            }
                        }
                    }
                    if was_reduced {
                        record_reduced_output(&shared.reduced_outputs, &nid);
                    }
                    if let Some(ref sink) = opts.vertex_payload_sink {
                        let (in_val, _in_lease) = resolved_in.unwrap_or_else(|| (serde_json::json!({}), None));
                        let out_json = audit_out_json.unwrap_or_default();
                        sink.post_payload(crate::runtime_services::VertexPayloadRecord {
                            vertex_id: nid.clone(),
                            iteration_index: None,
                            loop_iteration_path: None,
                            input_payload: Some(prepare_audit_payload(in_val, &sec_snap)),
                            output_payload: Some(prepare_audit_payload(
                                serde_json::Value::Object(out_json),
                                &sec_snap,
                            )),
                            already_redacted: true,
                        }).await;
                    }
                    let pnode = node_map[nid.as_str()];
                    let omit_null_result = pnode.component_id == "core.json-transform"
                        && pnode.data.get("operation").and_then(|v| v.as_str()) == Some("select");
                    let summary_obj = summarize_output(&pnode.component_id, &saved, Some(&sec_snap), omit_null_result);
                    mirror_live_output(opts, scope_graph.scope().is_none(), &nid, &saved);
                    drop(saved);
                    outputs.insert(nid.clone(), out_map);
                    status.insert(nid.clone(), VertexStatus::Built);
                    let mut built_ev = make_event("vertex-built", &snapshot.run_id, Some(&nid), (opts.clock)(), None, None, None, None, None, None, None);
                    built_ev.output_summary = Some(summary_obj);
                    attach_vertex_usage(&mut built_ev, &nid, &pnode.component_id, &shared.r2c_state);
                    events.push(built_ev);
                }
                Err(err) => {
                    if err.taken_over {
                        shared.taken_over.store(true, Ordering::SeqCst);
                        cancelled = true;
                        continue;
                    }
                    if err.cancelled || *shared.run_cancel_rx.borrow() {
                        status.insert(nid.clone(), VertexStatus::Cancelled);
                        cancelled = true;
                        let mut cancel_ev = make_event("vertex-cancelled", &snapshot.run_id, Some(&nid), (opts.clock)(), None, None, None, None, None, None, None);
                        attach_vertex_usage(&mut cancel_ev, &nid, &node_map[nid.as_str()].component_id, &shared.r2c_state);
                        events.push(cancel_ev);
                    } else {
                        if err.repeat_unsafe {
                            shared.unsafe_steps.lock().expect("unsafe steps lock").insert(nid.clone());
                        }
                        let node = node_map[nid.as_str()];
                        let policy = parse_error_policy(&node.data);
                        let has_err_c = snapshot.edges.iter().any(|e| e.source == nid && e.is_error_edge() && scope_set.contains(e.target.as_str()));
                        let err = wrap_component_thrown_error(&node.component_id, &nid, err);
                        let sec_snap = shared.live_secrets.lock().expect("live secrets lock").snapshot();
                        let summary = error_summary_of_compiled(&err, &sec_snap);
                        let handled = has_err_c || policy.continue_on_error;
                        let vf = VertexFailure {
                            vertex_id: nid.clone(),
                            component_type: node.component_id.clone(),
                            error_type: summary.error_type.clone(),
                            code: summary.code.clone(),
                            message: summary.message.clone(),
                            retryable: err.retryable,
                            user_message: summary.user_message.clone(),
                            handled,
                            retry_after_ms: err.retry_after_ms,
                        };
                        scope_failures.push(vf.clone());
                        shared.failures.lock().expect("failures lock").push(vf);
                        if let Some(ref sink) = opts.vertex_payload_sink {
                            let (in_val, _in_lease) = resolved_in.unwrap_or_else(|| (serde_json::json!({}), None));
                            sink.post_payload(crate::runtime_services::VertexPayloadRecord {
                                vertex_id: nid.clone(),
                                iteration_index: None,
                                loop_iteration_path: None,
                                input_payload: Some(prepare_audit_payload(in_val, &sec_snap)),
                                output_payload: None,
                                already_redacted: true,
                            }).await;
                        }
                        if has_err_c || policy.continue_on_error {
                            let packaged = package_error_json(&nid, &node.component_id, &err, &(opts.clock)(), shared.secret_set);
                            let mut m = BTreeMap::new();
                            m.insert(ERROR_OUTPUT_HANDLE.to_string(), packaged);
                            mirror_live_output(opts, scope_graph.scope().is_none(), &nid, &m);
                            outputs.insert(nid.clone(), m);
                            status.insert(nid.clone(), VertexStatus::FailedHandled);
                            let mut fh_ev = make_event("vertex-failed-handled", &snapshot.run_id, Some(&nid), (opts.clock)(), None, None, None, Some(summary), None, None, None);
                            attach_vertex_usage(&mut fh_ev, &nid, &node.component_id, &shared.r2c_state);
                            events.push(fh_ev);
                        } else {
                            status.insert(nid.clone(), VertexStatus::Failed);
                            failed = true;
                            halt = true;
                            let _ = branch_cancel_tx.send(true);
                            if first_err.is_none() {
                                first_err = Some(summary.message.clone());
                                first_sum = Some(summary.clone());
                                first_retry_after = err.retry_after_ms;
                            }
                            let mut fail_ev = make_event("vertex-failed", &snapshot.run_id, Some(&nid), (opts.clock)(), None, None, None, Some(summary), None, None, None);
                            attach_vertex_usage(&mut fail_ev, &nid, &node.component_id, &shared.r2c_state);
                            events.push(fail_ev);
                        }
                    }
                }
            }
            }
        }
    }

    drop(_bridge);
    let mut all_ran = ran;
    for ids in ran_in_items.into_values() {
        all_ran.extend(ids);
    }
    if !halt && !cancelled {
        if let Some(unseen) = scope_failures.iter().find(|f| {
            !parse_error_policy(&node_map[f.vertex_id.as_str()].data).continue_on_error
                && scope_graph.is_failure_unseen(&f.vertex_id, &all_ran)
        }) {
            failed = true;
            if first_err.is_none() {
                first_err = Some(unseen.message.clone());
                first_sum = Some(ErrorSummary {
                    error_type: unseen.error_type.clone(),
                    code: unseen.code.clone(),
                    message: unseen.message.clone(),
                    retryable: unseen.retryable,
                    user_message: unseen.user_message.clone(),
                });
                first_retry_after = unseen.retry_after_ms;
            }
        }
    }
    ScopeOutcome {
        outputs,
        hashes,
        first_unhandled_error: first_err,
        first_error_summary: first_sum,
        first_error_retry_after_ms: first_retry_after,
        failed,
        cancelled,
        halt_vertex_id: None,
        halt_reason: None,
        ran: all_ran,
    }
}

struct JoinDecision {
    run: bool,
    reason: Option<&'static str>,
    error_branch: Option<bool>,
    is_join: bool,
    error_fired: bool,
    stand_in: bool,
}

fn edge_carries_value(
    edge: &SnapshotEdge,
    outputs: &BTreeMap<String, BTreeMap<String, RawJson>>,
    status: &HashMap<String, VertexStatus>,
) -> bool {
    let Some(s) = status.get(&edge.source) else {
        return false;
    };
    if edge.is_error_edge() {
        return *s == VertexStatus::FailedHandled;
    }
    if *s != VertexStatus::Built {
        return false;
    }
    let val = outputs.get(&edge.source).and_then(|m| m.get(&edge.source_handle));
    !matches!(val, Some(v) if v.as_str() == BRANCH_NOT_TAKEN_SENTINEL)
}

fn resolve_join(
    incoming: &[&SnapshotEdge],
    outputs: &BTreeMap<String, BTreeMap<String, RawJson>>,
    status: &HashMap<String, VertexStatus>,
    error_branches: &HashMap<String, bool>,
    stand_ins: &HashSet<String>,
    runs_on_success: bool,
) -> JoinDecision {
    let mut fired: Vec<&SnapshotEdge> = Vec::new();
    let mut not_fired: Vec<&SnapshotEdge> = Vec::new();
    let mut dead: Vec<&SnapshotEdge> = Vec::new();
    let mut error_source_skipped = false;

    for edge in incoming {
        let branch = error_branches.get(&edge.source).copied();
        let carries = edge_carries_value(edge, outputs, status);
        if edge.is_error_edge() {
            if carries {
                fired.push(edge);
            } else {
                not_fired.push(edge);
                if status.get(&edge.source) != Some(&VertexStatus::Built) && branch != Some(false) {
                    error_source_skipped = true;
                }
            }
        } else if branch == Some(false) {
            not_fired.push(edge);
        } else if !carries {
            dead.push(edge);
        } else if branch == Some(true) {
            fired.push(edge);
        }
    }

    let behind_stand_in = incoming.iter().any(|e| stand_ins.contains(&e.source));
    let untaken_condition = incoming.iter().any(|e| {
        if e.is_error_edge() {
            return false;
        }
        outputs
            .get(&e.source)
            .and_then(|m| m.get(&e.source_handle))
            .is_some_and(|v| v.as_str() == BRANCH_NOT_TAKEN_SENTINEL)
    });
    let dead_reason = if untaken_condition {
        "conditional-branch-not-taken"
    } else {
        "upstream-failed"
    };

    if fired.is_empty() && not_fired.is_empty() {
        let any_failed_or_skipped = incoming.iter().any(|e| {
            matches!(
                status.get(&e.source),
                Some(VertexStatus::Failed) | Some(VertexStatus::Skipped) | Some(VertexStatus::FailedHandled) | Some(VertexStatus::Cancelled)
            )
        });
        if untaken_condition || any_failed_or_skipped {
            return JoinDecision {
                run: false,
                reason: Some(dead_reason),
                error_branch: None,
                is_join: false,
                error_fired: false,
                stand_in: false,
            };
        }
        return JoinDecision {
            run: true,
            reason: None,
            error_branch: None,
            is_join: false,
            error_fired: false,
            stand_in: behind_stand_in,
        };
    }

    let is_join = incoming.len() > 1;

    if fired.is_empty() {
        if runs_on_success {
            return if !dead.is_empty() {
                JoinDecision {
                    run: false,
                    reason: Some(dead_reason),
                    error_branch: None,
                    is_join,
                    error_fired: false,
                    stand_in: false,
                }
            } else {
                JoinDecision {
                    run: true,
                    reason: None,
                    error_branch: None,
                    is_join,
                    error_fired: false,
                    stand_in: behind_stand_in || error_source_skipped,
                }
            };
        }
        let source_missing = !dead.is_empty() || error_source_skipped;
        let reason = if source_missing { dead_reason } else { "conditional-branch-not-taken" };
        return JoinDecision {
            run: false,
            reason: Some(reason),
            error_branch: Some(false),
            is_join,
            error_fired: false,
            stand_in: source_missing,
        };
    }

    let all_dead_covered = dead.iter().all(|d| fired.iter().any(|f| f.target_handle == d.target_handle));
    if !all_dead_covered {
        return JoinDecision {
            run: false,
            reason: Some(dead_reason),
            error_branch: None,
            is_join,
            error_fired: false,
            stand_in: false,
        };
    }
    JoinDecision {
        run: true,
        reason: None,
        error_branch: if runs_on_success { None } else { Some(true) },
        is_join,
        error_fired: true,
        stand_in: behind_stand_in || !dead.is_empty() || error_source_skipped,
    }
}

fn build_upstream_json_map(
    outputs: &BTreeMap<String, BTreeMap<String, RawJson>>,
    refs: &HashSet<String>,
) -> HashMap<String, HashMap<String, serde_json::Value>> {
    // Only parse upstream vertices actually referenced by templates on this step
    // (avoids re-parsing unreferenced 10-50 MB sibling replies on every loop iteration).
    let mut needed_vertices: HashSet<&str> = HashSet::new();
    for r in refs {
        let root = r.split('.').next().unwrap_or("");
        if !root.is_empty() && root != "$loop" && root != "now" {
            needed_vertices.insert(root);
        }
    }
    let mut map = HashMap::with_capacity(needed_vertices.len());
    for vid in needed_vertices {
        if let Some(handles) = outputs.get(vid) {
            let mut hmap = HashMap::with_capacity(handles.len());
            for (hk, hv) in handles {
                hmap.insert(hk.clone(), hv.to_value());
            }
            map.insert(vid.to_string(), hmap);
        }
    }
    map
}

struct GatheredInputs {
    inputs: serde_json::Value,
    raw_wired: HashMap<String, RawJson>,
    error_payload_inputs: HashSet<String>,
    /// Why the step must not run. Apart from an error, because the check before a join still has
    /// to see whether the step is skipped.
    refusal: Option<NodeError>,
}

/// What `gather_inputs_for_vertex` knows of the run around the step.
struct GatherScope<'a> {
    nodes: &'a [SnapshotNode],
    log: Option<&'a crate::components::r2c_steps::R2cRunState>,
    now: &'a str,
}

impl<'a> GatherScope<'a> {
    fn of(shared: &'a SharedRunCtx<'_>) -> Self {
        Self { nodes: &shared.snapshot.nodes, log: Some(&shared.r2c_state), now: &shared.run_started_at }
    }

    /// How a message names the wire that brought a value.
    fn wire(&self, edge: &SnapshotEdge) -> String {
        let name = self
            .nodes
            .iter()
            .find(|n| n.id == edge.source)
            .and_then(|n| crate::input_schema::step_inputs(&n.component_id))
            .map_or(edge.source.as_str(), |step| step.name.as_str());
        format!("the wire from \"{name}\" ('{}', output '{}')", edge.source, edge.source_handle)
    }
}

#[derive(Debug)]
struct GatherError {
    err: NodeError,
    is_template_error: bool,
    referenced_node_id: Option<String>,
}

impl From<NodeError> for GatherError {
    fn from(err: NodeError) -> Self {
        Self {
            err,
            is_template_error: false,
            referenced_node_id: None,
        }
    }
}

/// Port of `unmetDeclaredFields` (`runner/src/engine/executor.ts:2275-2292`).
fn unmet_declared_fields(inputs: &serde_json::Value, check_values: bool) -> Vec<String> {
    let Some(fields) = inputs.get("__fields").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut missing = Vec::new();
    for field in fields {
        let Some(name) = field.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let value = inputs.get(name);
        let met = if value.is_some() && !check_values {
            true
        } else {
            match crate::components::triggers::parse_flow_io_field(field, value) {
                Ok(_) => true,
                // Malformed declaration: let build() report it loudly.
                Err(crate::components::triggers::FlowIoFieldError::BadDeclaration(_)) => true,
                Err(crate::components::triggers::FlowIoFieldError::InvalidValue(_)) => false,
            }
        };
        if !met {
            missing.push(name.to_string());
        }
    }
    missing
}

/// Port of `unmetPrerequisite` (`runner/src/engine/executor.ts:2208-2271`).
/// Returns `Some(skip_decision)` if a vertex allowed by `resolve_join` should be skipped instead.
#[allow(clippy::too_many_arguments)]
fn unmet_prerequisite(
    node: &SnapshotNode,
    incoming: &[&SnapshotEdge],
    join: &JoinDecision,
    outputs: &BTreeMap<String, BTreeMap<String, RawJson>>,
    status: &HashMap<String, VertexStatus>,
    error_branches: &HashMap<String, bool>,
    stand_ins: &HashSet<String>,
    snapshot_inputs: &HashMap<String, serde_json::Value>,
    loop_frame: Option<&LoopFrame>,
    scope: &GatherScope<'_>,
) -> Option<JoinDecision> {
    let not_taken = JoinDecision {
        run: false,
        reason: Some("conditional-branch-not-taken"),
        error_branch: None,
        is_join: join.is_join,
        error_fired: join.error_fired,
        stand_in: false,
    };
    let unmet = if join.is_join && !join.error_fired && !join.stand_in {
        not_taken
    } else {
        JoinDecision {
            run: false,
            reason: Some("upstream-failed"),
            error_branch: None,
            is_join: join.is_join,
            error_fired: join.error_fired,
            stand_in: false,
        }
    };
    let make_unmet = || JoinDecision {
        run: false,
        reason: unmet.reason,
        error_branch: None,
        is_join: unmet.is_join,
        error_fired: unmet.error_fired,
        stand_in: false,
    };
    let make_not_taken = || JoinDecision {
        run: false,
        reason: Some("conditional-branch-not-taken"),
        error_branch: None,
        is_join: join.is_join,
        error_fired: join.error_fired,
        stand_in: false,
    };

    let gathered = match gather_inputs_for_vertex(node, incoming, outputs, status, snapshot_inputs, loop_frame, scope) {
        Ok(g) => g,
        Err(ge) => {
            if !ge.is_template_error {
                return if join.stand_in { Some(make_unmet()) } else { None };
            }
            if let Some(ref src) = ge.referenced_node_id {
                if error_branches.get(src) == Some(&false) {
                    return Some(if join.stand_in { make_unmet() } else { make_not_taken() });
                }
                if join.stand_in || stand_ins.contains(src) {
                    return Some(make_unmet());
                }
                if join.is_join && status.get(src).is_some_and(|st| *st != VertexStatus::Built) {
                    return Some(make_unmet());
                }
            } else if join.stand_in {
                return Some(make_unmet());
            }
            return None;
        }
    };

    if !join.is_join && !join.stand_in {
        return None;
    }

    let inputs = if !crate::components::triggers::is_generic_trigger(&node.component_id) {
        crate::input_schema::apply_default_inputs(&node.component_id, &gathered.inputs)
    } else {
        gathered.inputs.clone()
    };

    let mut missing = if !crate::components::triggers::is_generic_trigger(&node.component_id) {
        crate::input_schema::missing_manifest_required_inputs(&node.component_id, &inputs)
    } else {
        Vec::new()
    };
    missing.extend(unmet_declared_fields(&inputs, join.stand_in));

    if !missing.is_empty() {
        let feeding: Vec<Vec<&&SnapshotEdge>> = missing
            .iter()
            .map(|name| incoming.iter().filter(|e| e.target_handle == *name).collect())
            .collect();
        if feeding.iter().any(|edges| edges.is_empty()) {
            return None;
        }
        let waits_for_error = feeding.iter().any(|edges| {
            edges.iter().any(|e| {
                (e.is_error_edge() || error_branches.contains_key(&e.source))
                    && !edge_carries_value(e, outputs, status)
            })
        });
        return if waits_for_error || join.stand_in {
            Some(make_unmet())
        } else {
            None
        };
    }

    if join.stand_in && gathered.refusal.is_some() {
        return Some(make_unmet());
    }
    if join.stand_in
        && !crate::components::triggers::is_generic_trigger(&node.component_id)
        && crate::input_schema::has_step_schema(&node.component_id)
    {
        let exempt: HashSet<&str> = gathered
            .error_payload_inputs
            .iter()
            .map(String::as_str)
            .collect();
        let exempt_opt = if exempt.is_empty() { None } else { Some(&exempt) };
        if crate::input_schema::validate_step_inputs_runtime(
            &node.component_id,
            version_as_u64(&node.component_version),
            &inputs,
            exempt_opt,
        )
        .is_err()
        {
            return Some(make_unmet());
        }
    }
    None
}

/// Port of `outsideStateFor` (`runner/src/engine/loop-executor.ts:642-652`).
fn outside_state_for(
    body_graph: &ScopeGraph,
    body_nodes: &[&SnapshotNode],
    snapshot_edges: &[SnapshotEdge],
    base_status: &HashMap<String, VertexStatus>,
    base_error_branches: &HashMap<String, bool>,
    base_stand_ins: &HashSet<String>,
) -> (HashMap<String, bool>, HashSet<String>) {
    let wired: HashSet<String> = body_graph.outside_sources(snapshot_edges);
    let settings = serde_json::to_string(
        &body_nodes
            .iter()
            .map(|v| &v.data)
            .collect::<Vec<_>>(),
    )
    .unwrap_or_default();
    let allowed: HashSet<&str> = base_status
        .keys()
        .filter(|id| {
            !body_graph.runs_here(id)
                && (wired.contains(id.as_str()) || {
                    let quoted = serde_json::to_string(id.as_str()).unwrap_or_default();
                    let inner = quoted.get(1..quoted.len().saturating_sub(1)).unwrap_or(id.as_str());
                    settings.contains(inner)
                })
        })
        .map(String::as_str)
        .collect();
    let eb = base_error_branches
        .iter()
        .filter(|(k, _)| allowed.contains(k.as_str()))
        .map(|(k, &v)| (k.clone(), v))
        .collect();
    let si = base_stand_ins
        .iter()
        .filter(|k| allowed.contains(k.as_str()))
        .cloned()
        .collect();
    (eb, si)
}

impl GatheredInputs {
    fn unless_refused(mut self) -> Result<Self, GatherError> {
        match self.refusal.take() {
            Some(err) => Err(err.into()),
            None => Ok(self),
        }
    }

    fn raw_or_value(&self, name: &str, max_depth: usize) -> Option<RawJson> {
        if let Some(rj) = self.raw_wired.get(name) {
            return Some(rj.clone());
        }
        self.inputs
            .get(name)
            .and_then(|v| RawJson::from_string(v.to_string(), max_depth).ok())
    }
}

/// `computeBackoffMs` of the HTTP step: 1 s, 2 s … 30 s, and 20 % more or less.
fn http_backoff(attempt: usize) -> Duration {
    let base = (1000.0 * 2f64.powi(attempt.min(10) as i32)).min(30_000.0);
    let random = (uuid::Uuid::new_v4().as_u128() >> 75) as f64 / (1u64 << 53) as f64;
    Duration::from_secs_f64(base * (1.0 + 0.2 * (random * 2.0 - 1.0)) / 1000.0)
}

/// An error that says that the step did not run, because of a value.
fn refused_input(error_type: &'static str, code: &'static str, message: String) -> NodeError {
    NodeError {
        error_type,
        code: std::borrow::Cow::Borrowed(code),
        evidence: crate::repeat_safety::ErrorEvidence {
            proven_not_applied: true,
            input_refused: true,
            ..Default::default()
        },
        ..NodeError::plain(message)
    }
}

/// The last of several values for one input is used. When a failure is among them, the step may run
/// as if nothing had failed, so the log says it (`warnOfLostFailures`).
fn warn_of_lost_failures(node: &SnapshotNode, arrived: &[(&str, Vec<&SnapshotEdge>)], scope: &GatherScope<'_>) {
    let Some(log) = scope.log else {
        return;
    };
    for (input, edges) in arrived {
        if edges.len() < 2 || !edges.iter().any(|e| e.is_error_edge()) || !log.is_first_lost_failure(&node.id, input) {
            continue;
        }
        let list: Vec<String> = edges
            .iter()
            .map(|e| format!("the {} of '{}'", if e.is_error_edge() { "failure" } else { "value" }, e.source))
            .collect();
        let message = format!(
            "The input '{input}' got more than one value: {}. Only the last one is used. Wire them to inputs or steps of their own.",
            list.join(" and ")
        );
        log.emit_log(&node.id, "warn", message.clone(), None);
        log.emit_stream_log(&node.id, "warn", &message, None);
    }
}

/// Port of `gatherInputsForVertex` (`runner/src/engine/executor.ts`).
/// Order: literal config -> root/loop seed -> wired edges (coerced) -> inline `{{templates}}`
/// (an inline template wins over a wired edge to the same input), then what an empty or a wrong
/// value means for the step (`value_rules`).
fn gather_inputs_for_vertex(
    node: &SnapshotNode,
    incoming: &[&SnapshotEdge],
    outputs: &BTreeMap<String, BTreeMap<String, RawJson>>,
    status: &HashMap<String, VertexStatus>,
    snapshot_inputs: &HashMap<String, serde_json::Value>,
    parent_frame: Option<&LoopFrame>,
    scope: &GatherScope<'_>,
) -> Result<GatheredInputs, GatherError> {
    use crate::value_rules;

    let mut config = node.data.as_object().cloned().unwrap_or_default();
    config.remove("componentId");
    let mut merged = config.clone();
    let mut raw_wired: HashMap<String, RawJson> = HashMap::new();
    let mut error_payload_inputs: HashSet<String> = HashSet::new();

    if incoming.is_empty() || parent_frame.is_some() {
        if let Some(seed) = snapshot_inputs.get(&node.id) {
            crate::components::triggers::apply_seed(&mut merged, Some(seed));
        }
    }
    // Nothing comes before a root, so its braces are for the web app.
    if incoming.is_empty() {
        return Ok(GatheredInputs {
            inputs: serde_json::Value::Object(merged),
            raw_wired,
            error_payload_inputs,
            refusal: None,
        });
    }

    let step = crate::input_schema::step_inputs(&node.component_id);
    // What came for each input, in the order in which it took its place.
    let mut arrived: Vec<(&str, Vec<&SnapshotEdge>)> = Vec::new();
    for &e in incoming {
        let target = e.target_handle.as_str();
        if matches!(target, "__proto__" | "constructor" | "prototype") || !edge_carries_value(e, outputs, status) {
            continue;
        }
        let Some(upstream) = outputs.get(&e.source) else {
            continue;
        };
        raw_wired.remove(target);
        error_payload_inputs.remove(target);
        if let Some(raw) = upstream.get(&e.source_handle) {
            if e.is_error_edge() {
                error_payload_inputs.insert(target.to_string());
            }
            let value = raw.to_value();
            let kind = step
                .and_then(|s| s.inputs.iter().find(|i| i.name == target))
                .map_or("", |i| i.kind.as_str());
            if !matches!(kind, "STRING" | "MULTILINE_STRING" | "INTEGER" | "BOOLEAN") {
                raw_wired.insert(target.to_string(), raw.clone());
            }
            merged.insert(target.to_string(), value_rules::coerce_wired_value(value, kind));
        } else {
            merged.shift_remove(target);
        }
        match arrived.iter_mut().find(|(name, _)| *name == target) {
            Some((_, edges)) => edges.push(e),
            None => arrived.push((target, vec![e])),
        }
    }
    let is_edge_targeted = |name: &str| incoming.iter().any(|e| e.target_handle == name);

    let mut refusal: Option<NodeError> = None;
    if let Some(step) = step {
        let is_active = |input: &crate::input_schema::StepInput, merged: &serde_json::Map<String, serde_json::Value>| {
            !input.has_condition()
                || crate::input_schema::apply_default_inputs(&node.component_id, &serde_json::Value::Object(merged.clone()))
                    .as_object()
                    .is_some_and(|all| input.is_active(all))
        };
        let is_address_of_change = value_rules::changes_at_address(step, &node.component_id, &merged);
        // Judged when all fields are known: one that is hidden by another is not used.
        let mut empties: Vec<(&crate::input_schema::StepInput, String)> = Vec::new();
        let mut up_map = None;
        for input in &step.inputs {
            let name = input.name.as_str();
            let literal = if is_edge_targeted(name) { config.get(name) } else { merged.get(name) };
            let Some(text) = literal.and_then(|v| v.as_str()).filter(|s| s.contains("{{")).map(str::to_string) else {
                continue;
            };
            let input_type = match input.kind.as_str() {
                "STRING" | "MULTILINE_STRING" => InputKind::String,
                "DATA" => InputKind::Data,
                _ => continue,
            };
            // The editor hides this input and svc does not check it at publish, so the template may
            // refer to a step that is gone. As if left empty.
            if !is_active(input, &merged) {
                if merged.get(name).and_then(|v| v.as_str()) == Some(text.as_str()) {
                    merged.shift_remove(name);
                }
                continue;
            }
            if input.literal {
                continue;
            }
            let up_map = up_map.get_or_insert_with(|| {
                let mut refs: HashSet<String> = HashSet::new();
                collect_template_refs(&serde_json::Value::Object(config.clone()), &mut refs);
                collect_template_refs(&serde_json::Value::Object(merged.clone()), &mut refs);
                build_upstream_json_map(outputs, &refs)
            });
            let forbidden = value_rules::forbidden_parts(step, name, &merged);
            let resolved = resolve_template(&text, &ResolverContext {
                vertex_id: &node.id,
                input_name: name,
                input_type,
                empty_rule: Some(input.empty_rule()),
                must_not_be_blank: !step.read_only,
                is_address_of_change,
                forbidden_parts: forbidden,
                upstream_outputs: up_map,
                loop_frame: parent_frame.map(|f| &f.tpl_frame),
                now: scope.now,
            });
            match resolved {
                Ok(value) => {
                    raw_wired.remove(name);
                    if value.is_null() && input_type != InputKind::Data {
                        // As if left empty. Never '' instead: that can clear a value or address a default.
                        merged.shift_remove(name);
                        if input.required {
                            empties.push((input, format!("its variable {} is empty (null).", crate::input_schema::js_trim(&text))));
                        }
                    } else {
                        merged.insert(name.to_string(), value);
                    }
                    // The author's own expression replaced what the wire brought.
                    error_payload_inputs.remove(name);
                    arrived.retain(|(input, _)| *input != name);
                }
                Err(e) if e.code == "TEMPLATE_EMPTY_VALUE" => {
                    raw_wired.remove(name);
                    merged.shift_remove(name);
                    let problem = if e.is_in_filter {
                        value_rules::problem_of_filter(forbidden)
                    } else {
                        value_rules::problem_of_empty_variable(e.is_null)
                    };
                    empties.push((input, format!("its variable {} {problem}", e.variable.unwrap_or_default())));
                }
                Err(e) => {
                    return Err(GatherError {
                        referenced_node_id: e.referenced_node_id,
                        is_template_error: true,
                        err: refused_input("TemplateResolutionError", e.code, e.message),
                    });
                }
            }
        }

        let last_of = |name: &str| {
            arrived
                .iter()
                .find(|(input, _)| *input == name)
                .and_then(|(_, edges)| edges.last().copied())
                .filter(|e| !error_payload_inputs.contains(&e.target_handle))
        };
        // What a wire brought and no text of the author replaced follows the same rule.
        for input in &step.inputs {
            let Some(edge) = last_of(&input.name) else {
                continue;
            };
            let value = merged.get(&input.name);
            // The check for a missing input knows whether an error handler stood in.
            if value.is_none() && input.required {
                continue;
            }
            if let Some(problem) = value_rules::problem_of_value(step, input, value, &merged) {
                empties.push((input, format!("{} {problem}", scope.wire(edge))));
            } else if value.is_some_and(|v| v.is_null()) && !input.required && input.kind.ends_with("STRING") {
                // As with a variable: null leaves an optional text empty.
                merged.shift_remove(&input.name);
            }
        }
        let mut not_whole: Option<String> = None;
        for input in step.inputs.iter().filter(|i| i.kind == "INTEGER") {
            let Some(edge) = last_of(&input.name) else {
                continue;
            };
            let value = merged.get(&input.name);
            if value.and_then(|v| v.as_str()).is_some_and(|s| crate::input_schema::js_trim(s).is_empty()) {
                // As if left empty.
                merged.shift_remove(&input.name);
                if input.required {
                    empties.push((input, format!("{} brings an empty text.", scope.wire(edge))));
                }
                continue;
            }
            if let Some(problem) = value_rules::problem_of_whole_number(value, input.label()) {
                if not_whole.is_none() && is_active(input, &merged) {
                    not_whole = Some(format!(
                        "\"{}\" of vertex '{}' needs a whole number, but {} {problem}",
                        input.label(),
                        node.id,
                        scope.wire(edge)
                    ));
                }
            }
        }
        refusal = empties
            .iter()
            .find(|(input, _)| is_active(input, &merged))
            .map(|(input, problem)| {
                refused_input(
                    "EngineError",
                    "ENGINE_MISSING_INPUT",
                    format!("\"{}\" of vertex '{}' needs a value, but {problem}", input.label(), node.id),
                )
            })
            .or_else(|| not_whole.map(|message| refused_input("EngineError", "ENGINE_VALIDATION_FAILED", message)));
    }
    warn_of_lost_failures(node, &arrived, scope);
    if let Some(step) = step {
        let place = value_rules::problem_of_place(step, &merged, |name| match config.get(name).and_then(|v| v.as_str()) {
            Some(literal) if literal.contains("{{") => Some(crate::template::typed_shape(literal)),
            _ => is_edge_targeted(name).then(|| "x".to_string()),
        });
        if let Some((name, problem)) = place {
            let label = step.inputs.iter().find(|i| i.name == name).map_or(name, |i| i.label());
            refusal.get_or_insert_with(|| {
                refused_input("EngineError", "ENGINE_MISSING_INPUT", format!("\"{label}\" of vertex '{}' {problem}", node.id))
            });
        }
    }

    Ok(GatheredInputs {
        inputs: serde_json::Value::Object(merged),
        raw_wired,
        error_payload_inputs,
        refusal,
    })
}

/// For the comparison with Node: what `gather_inputs_for_vertex` makes of one step, here `s`, and
/// the steps before it.
#[doc(hidden)]
pub fn gather_inputs_for_comparison(
    nodes: &[SnapshotNode],
    edges: &[SnapshotEdge],
    outputs: &BTreeMap<String, BTreeMap<String, RawJson>>,
    failed: &[String],
    now: &str,
) -> serde_json::Value {
    let status = nodes
        .iter()
        .map(|n| (n.id.clone(), if failed.contains(&n.id) { VertexStatus::FailedHandled } else { VertexStatus::Built }))
        .collect();
    let log = crate::components::r2c_steps::R2cRunState::default();
    let node = nodes.iter().find(|n| n.id == "s").expect("the step");
    let incoming: Vec<&SnapshotEdge> = edges.iter().collect();
    let scope = GatherScope { nodes, log: Some(&log), now };
    let mut answer = match gather_inputs_for_vertex(node, &incoming, outputs, &status, &HashMap::new(), None, &scope) {
        Ok(got) => {
            let mut failures: Vec<&String> = got.error_payload_inputs.iter().collect();
            failures.sort();
            serde_json::json!({
                "inputs": got.inputs,
                "failures": failures,
                "refusal": got.refusal.map(|e| [e.code.to_string(), e.message]),
            })
        }
        Err(e) => serde_json::json!({ "error": [e.err.code.to_string(), e.err.message] }),
    };
    let mut warnings: Vec<String> = log.snapshot_step_logs().into_iter().map(|l| l.message).collect();
    warnings.sort();
    answer["warnings"] = serde_json::json!(warnings);
    answer
}

#[allow(clippy::too_many_arguments)]
async fn run_node(
    shared: &SharedRunCtx<'_>,
    scope_graph: &ScopeGraph,
    ran_in_loop: Option<&Arc<Mutex<HashSet<String>>>>,
    scope_error_branches: &HashMap<String, bool>,
    scope_stand_ins: &HashSet<String>,
    node: &SnapshotNode,
    incoming: &[&SnapshotEdge],
    outputs: &BTreeMap<String, BTreeMap<String, RawJson>>,
    status: &HashMap<String, VertexStatus>,
    gathered: &GatheredInputs,
    events: &mut EventSink,
    parent_frame: Option<&LoopFrame>,
    loop_depth: usize,
    cancel_rx: watch::Receiver<bool>,
    step_timed_out: Arc<AtomicBool>,
) -> Result<BTreeMap<String, RawJson>, NodeError> {
    let snapshot = shared.snapshot;
    let prepared_replies = shared.prepared_replies;
    let opts = shared.opts;
    let witness = shared.witness;
    let attempt_counters = shared.attempt_counters;
    let validated_owned;
    let defaulted_owned;
    let defaulted_inputs = if !crate::components::triggers::is_generic_trigger(&node.component_id) {
        defaulted_owned = crate::input_schema::apply_default_inputs(&node.component_id, &gathered.inputs);
        &defaulted_owned
    } else {
        &gathered.inputs
    };
    let data = if !crate::components::triggers::is_generic_trigger(&node.component_id)
        && crate::input_schema::has_step_schema(&node.component_id)
    {
        let exempt: HashSet<&str> = gathered.error_payload_inputs.iter().map(String::as_str).collect();
        let exempt_opt = if exempt.is_empty() { None } else { Some(&exempt) };
        validated_owned = validate_vertex_inputs(
            &node.id,
            crate::input_schema::validate_step_inputs_runtime(
                &node.component_id,
                version_as_u64(&node.component_version),
                defaulted_inputs,
                exempt_opt,
            ),
        )?;
        &validated_owned
    } else {
        defaulted_inputs
    };
    let mut map = BTreeMap::new();

    match node.component_id.as_str() {
        cid if crate::connectors::registry::is_connector_step(cid) => {
            let conn_kind = crate::connectors::registry::connector_kind(cid);
            let mut resolved_conn: Option<crate::runtime_services::ResolvedConnectorCreds> = None;
            if conn_kind == Some(crate::connectors::registry::ConnectorKind::Action) {
                if let Some(conn_id) = data
                    .get("connectorInstanceId")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    if let Some(ref resolver) = opts.credential_resolver {
                        let resolved = resolver.resolve(conn_id, &snapshot.run_id).await?;
                        resolved_conn = Some(resolved);
                    } else if let Some(cmap) = snapshot.creds.get(conn_id) {
                        let auth_type = cmap
                            .get("authType")
                            .cloned()
                            .unwrap_or_else(|| "API_KEY".to_string());
                        let mut creds_obj = serde_json::Map::new();
                        for (k, v) in cmap {
                            if k != "authType" {
                                creds_obj.insert(k.clone(), serde_json::Value::String(v.clone()));
                            }
                        }
                        resolved_conn = Some(crate::runtime_services::ResolvedConnectorCreds {
                            vendor: None,
                            auth_type,
                            creds: serde_json::Value::Object(creds_obj),
                        });
                    }
                }
            }
            let http_opts = HttpGuardOptions {
                allow_insecure_http: opts.allow_insecure_http,
                allow_private_ips: opts.allow_private_ips,
                on_customer_agent: opts.on_customer_agent,
                max_response_bytes: opts.max_response_bytes,
                timeout: Duration::from_secs(30),
                moved_bytes: Some(Arc::default()),
                body_stall_timeout: opts.body_stall_timeout,
                extra_ca_cert_der: opts.extra_ca_cert_der.clone(),
                cancel_rx: Some(cancel_rx.clone()),
                memory_budget: opts
                    .memory_budget
                    .as_ref()
                    .map(|b| (Arc::clone(b), shared.budget_run_id)),
                org_id: opts.org_id.clone().or_else(|| snapshot.organization_id.clone()),
                write_guard: opts.write_guard.clone().map(|wg| HttpWriteGuard {
                    guard: wg,
                    vertex_id: node.id.clone(),
                    harmless: crate::connectors::registry::repeat_safety(cid, data)
                        != RepeatSafety::Unsafe,
                }),
                effect_scope: Some(Arc::clone(&shared.effect_scope)),
                test_origin_rewrites: opts.test_origin_rewrites.clone(),
                ..Default::default()
            };
            let tagged_loop_path = parent_frame
                .map(|f| scope_graph.iteration_path(&node.id, &f.loop_iteration_path));
            let ctx = crate::connectors::registry::ConnectorContext {
                component_id: cid,
                version: version_as_u64(&node.component_version).unwrap_or(1),
                inputs: data,
                raw_inputs: &gathered.inputs,
                connection: resolved_conn.as_ref(),
                http_opts: &http_opts,
                witness,
                cancel_rx: Some(cancel_rx.clone()),
                clock: &*opts.clock,
                flow_run_id: &snapshot.run_id,
                vertex_id: &node.id,
                loop_iteration_path: tagged_loop_path.as_deref(),
                idempotency_scope: None,
                instant_rate_limit_sleep: false,
            };
            let out_val = crate::components::r2c_steps::CURRENT_R2C_RUN_STATE
                .scope(
                    Arc::clone(&shared.r2c_state),
                    crate::connectors::registry::execute(&ctx),
                )
                .await
                .map_err(|e| {
                let evidence = crate::repeat_safety::ErrorEvidence {
                    proven_not_applied: matches!(
                        e.status,
                        Some(s) if crate::repeat_safety::is_refusal_status(s)
                    ),
                    input_refused: matches!(e.status, Some(400 | 401 | 403 | 404 | 422 | 429)),
                    http_status: e.status,
                    is_rate_limited_or_auth_failed: matches!(
                        e.code.as_str(),
                        "CONNECTOR_AUTH_FAILED" | "CONNECTOR_RATE_LIMITED"
                    ),
                    is_repeat_unsafe_mark: e.repeat_unsafe,
                    ..Default::default()
                };
                let repeat_unsafe = !shared
                    .effect_scope
                    .may_repeat_after(&evidence, crate::repeat_safety::RepeatWhen::Later);
                let eff_retryable = !repeat_unsafe && e.retryable;
                NodeError {
                    error_type: if eff_retryable {
                        "RetryableEngineError"
                    } else {
                        "ConnectorError"
                    },
                    code: std::borrow::Cow::Owned(e.code),
                    message: e.message.clone(),
                    retryable: eff_retryable,
                    repeat_unsafe,
                    user_message: Some(e.message),
                    cancelled: false,
                    error_kind: None,
                    retry_after_ms: e.retry_after_ms,
                    taken_over: false,
                    evidence,
                }
            })?;
            if let Some(out_obj) = out_val.as_object() {
                for (k, v) in out_obj {
                    let s = serde_json::to_string(v).map_err(|e| NodeError::plain(e.to_string()))?;
                    map.insert(
                        k.clone(),
                        RawJson::from_string(s, opts.max_json_depth)
                            .map_err(|e| NodeError::plain(e.to_string()))?,
                    );
                }
            }
        }
        cid if crate::components::triggers::is_generic_trigger(cid) => {
            let now_iso = (opts.clock)();
            let out_val = crate::components::triggers::execute_generic_trigger(
                cid,
                &data,
                opts.actor_user_id.as_deref(),
                &now_iso,
            )
            .map_err(|msg| NodeError {
                error_type: "ComponentError",
                code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED"),
                message: msg.clone(),
                retryable: false,
                repeat_unsafe: false,
                user_message: Some(msg),
                cancelled: false,
                error_kind: None,
                retry_after_ms: None,
                taken_over: false,
                evidence: crate::repeat_safety::ErrorEvidence::default(),
            })?;
            if let Some(out_obj) = out_val.as_object() {
                for (k, v) in out_obj {
                    let s = serde_json::to_string(v).map_err(|e| NodeError::plain(e.to_string()))?;
                    map.insert(
                        k.clone(),
                        RawJson::from_string(s, opts.max_json_depth)
                            .map_err(|e| NodeError::plain(e.to_string()))?,
                    );
                }
            }
        }
        "kineticflux.http_request" => {
            let method = data.get("method").and_then(|v| v.as_str()).unwrap_or("GET").to_ascii_uppercase();
            let raw_url = data.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let url = http_request::url_with_query(raw_url, data.get("queryParams").and_then(|v| v.as_object()));
            let mut headers = http_request::own_headers(data.get("headers").and_then(|v| v.as_object()));
            let body_raw = if let Some(prepared) = prepared_replies.get(&node.id) {
                let effect = crate::http_guard::classify_http_effect(&method, &url, &headers);
                witness.record(&url, &method, effect, Some(200));
                if prepared.len() > opts.max_response_bytes {
                    return Err(NodeError::plain(format!("Response exceeded {} byte cap", opts.max_response_bytes)));
                }
                let parsed = RawJson::parse(Arc::clone(prepared), opts.max_json_depth).map_err(|e| NodeError::plain(e.to_string()))?;
                if parsed.kind() == JsonKind::Object {
                    if let Ok(Some(seq)) = parsed.get_field("__kfStubAttempts") {
                        if seq.kind() == JsonKind::Array {
                            let mut items = Vec::new();
                            let mut it = seq.iter_array().map_err(|e| NodeError::plain(e.to_string()))?;
                            while let Some(elem) = it.next_item().map_err(|e| NodeError::plain(e.to_string()))? {
                                items.push(elem);
                            }
                            if !items.is_empty() {
                                let idx = {
                                    let mut guard = attempt_counters.lock().unwrap();
                                    let entry = guard.entry(node.id.clone()).or_insert(0);
                                    let cur = *entry;
                                    *entry += 1;
                                    cur
                                };
                                let pick = &items[idx % items.len()];
                                if let Ok(Some(fail_val)) = pick.get_field("fail") {
                                    let msg = fail_val.decode_string().unwrap_or_else(|| fail_val.as_str().to_string());
                                    return Err(NodeError::plain(msg));
                                }
                                let b = pick
                                    .get_field("body")
                                    .map_err(|e| NodeError::plain(e.to_string()))?
                                    .unwrap_or_else(|| RawJson::literal("null"));
                                map.insert("body".into(), b);
                                return Ok(map);
                            }
                        }
                    }
                }
                parsed
            } else {
                let body_type = data.get("bodyType").and_then(|v| v.as_str()).unwrap_or("none");
                let body = gathered.raw_or_value("body", opts.max_json_depth);
                let req_body = http_request::encode_body(&method, body_type, body.as_ref(), &mut headers)
                    .map_err(|reason| NodeError {
                        error_type: "EngineError",
                        code: std::borrow::Cow::Borrowed("CONNECTOR_API_ERROR"),
                        ..NodeError::pre_send(format!("HTTP {method} {url}: body could not be encoded as {body_type}: {reason}"))
                    })?
                    .map(bytes::Bytes::from);

                let max_attempts = data
                    .get("maxAttempts")
                    .and_then(|v| v.as_f64())
                    .map(|f| (f.trunc() as i64).clamp(1, 10) as usize)
                    .unwrap_or(3);
                let retry_on_statuses: Vec<u16> = match data.get("retryOnStatuses").and_then(|v| v.as_array()) {
                    Some(arr) => arr
                        .iter()
                        // The editor saves them as texts.
                        .map(|x| crate::js_number::js_parse_int(&crate::js_number::js_string(x)) as u16)
                        .collect(),
                    None => vec![408, 429, 500, 502, 503, 504],
                };
                let retry_non_idempotent = data.get("retryNonIdempotent").and_then(|v| v.as_bool()) == Some(true);
                let follow_redirects = data.get("followRedirects").and_then(|v| v.as_bool()) == Some(true);
                let timeout_s = data
                    .get("timeoutSeconds")
                    .and_then(|v| v.as_f64())
                    .map(|f| (f.trunc() as i64).clamp(1, 300) as u64)
                    .unwrap_or(30);

                let resolved_org = snapshot
                    .organization_id
                    .clone()
                    .or_else(|| opts.org_id.clone())
                    .filter(|s| !s.trim().is_empty());
                let mut h_opts = HttpGuardOptions {
                    allow_insecure_http: opts.allow_insecure_http,
                    allow_private_ips: opts.allow_private_ips,
                    max_response_bytes: opts.max_response_bytes,
                    max_redirects: if follow_redirects { 5 } else { 0 },
                    return_redirect_response: !follow_redirects,
                    packing: crate::http_guard::Packing::UnpackIfWhole,
                    timeout: Duration::from_secs(timeout_s),
                    body_stall_timeout: opts.body_stall_timeout,
                    extra_ca_cert_der: opts.extra_ca_cert_der.clone(),
                    cancel_rx: Some(cancel_rx.clone()),
                    memory_budget: opts.memory_budget.as_ref().map(|b| (Arc::clone(b), shared.budget_run_id)),
                    org_id: resolved_org,
                    ..Default::default()
                };
                if let Some(conn_id) = data.get("connectorInstanceId").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    let (resolved, auth_headers, extra_cred_headers) =
                        crate::generic_http_auth::resolve_generic_http_envelope(
                            opts.credential_resolver.as_ref(),
                            &snapshot.creds,
                            &snapshot.run_id,
                            "kineticflux.http_request",
                            conn_id,
                            true,
                        )
                        .await
                        .map_err(|err| {
                            if err.may_pass {
                                return NodeError::from(err);
                            }
                            let err = err.message;
                            let is_conn_mismatch = err.contains("expected generic_http")
                                || err.contains("not found")
                                || err.contains("no credential");
                            let code = if is_conn_mismatch {
                                "CONNECTOR_API_ERROR"
                            } else {
                                "CONNECTOR_AUTH_FAILED"
                            };
                            let msg = if is_conn_mismatch {
                                format!("HTTP {method} {url}: {err}")
                            } else {
                                format!("HTTP {method} {url}: auth failed: {err}")
                            };
                            NodeError {
                                error_type: "EngineError",
                                code: std::borrow::Cow::Borrowed(code),
                                ..NodeError::pre_send(msg)
                            }
                        })?;
                    if let Some(cobj) = resolved.creds.as_object() {
                        let mut g = shared.live_secrets.lock().expect("live secrets lock");
                        for (k, v) in cobj {
                            if matches!(k.as_str(), "headerName" | "vendor" | "authType") {
                                continue;
                            }
                            if let Some(s) = v.as_str().filter(|s| s.len() >= 4) {
                                g.add_stored(s);
                            }
                        }
                    }
                    // The login of the connection wins over a header of the author, as in Node.
                    for (k, v) in auth_headers {
                        headers.insert(k.clone(), v.clone());
                        h_opts.credential_headers.insert(k, v);
                    }
                    for (k, v) in extra_cred_headers {
                        h_opts.credential_headers.insert(k, v);
                    }
                }

                let safety = repeat_safety_of_http_request(&method, &url, &headers);
                let may_retry_ambiguous = retry_non_idempotent || safety != RepeatSafety::Unsafe;
                h_opts.write_guard = opts.write_guard.as_ref().map(|g| HttpWriteGuard {
                    guard: Arc::clone(g),
                    vertex_id: node.id.clone(),
                    harmless: safety != RepeatSafety::Unsafe,
                });

                let req_kind = if safety == RepeatSafety::ReadOnly {
                    crate::repeat_safety::RequestKind::Read
                } else {
                    crate::repeat_safety::RequestKind::Write
                };
                let trace = Arc::new(crate::http_guard::HopTrace::default());
                h_opts.hop_trace = Some(Arc::clone(&trace));
                let may_repeat = |refused: bool| retry_non_idempotent || trace.may_repeat(refused);
                let mut last_resp = None;
                let mut last_err: Option<NodeError> = None;
                let mut attempts_made: usize = 0;
                for attempt in 0..max_attempts {
                    attempts_made += 1;
                    let applies = shared.effect_scope.record_http_start(req_kind, false);
                    match guarded_fetch(&url, &method, headers.clone(), req_body.clone(), &h_opts, witness).await {
                        Ok(resp) => {
                            let status_code = resp.status;
                            shared.effect_scope.record_http_status(req_kind, status_code, applies);
                            let should_retry_status = retry_on_statuses.contains(&status_code)
                                && (may_retry_ambiguous || status_code == 429)
                                && may_repeat(status_code == 429);
                            let retry_after = crate::connectors::helpers::parse_retry_after_ms(resp.headers.get("retry-after").map(String::as_str));
                            last_resp = Some(resp);
                            last_err = None;
                            if should_retry_status
                                && attempt + 1 < max_attempts
                                && retry_after.is_none_or(|ms| ms <= crate::connectors::rate_limit_wait::MAX_RETRY_AFTER_WAIT_MS)
                            {
                                // `Retry-After: 0` does not remove the backoff.
                                let wait = http_backoff(attempt).max(Duration::from_millis(retry_after.unwrap_or(0)));
                                if crate::connectors::rate_limit_wait::sleep_unless_cancelled(wait, Some(&cancel_rx)).await {
                                    continue;
                                }
                                if !step_timed_out.load(Ordering::SeqCst) {
                                    return Err(NodeError::cancelled());
                                }
                            }
                            break;
                        }
                        Err(e) => {
                            let pre_resp_ev = matches!(e, HttpGuardError::PreResponseTransport(_) | HttpGuardError::InvalidUrl(_) | HttpGuardError::BlockedHost | HttpGuardError::InsecureHttp | HttpGuardError::InvalidHeader(_) | HttpGuardError::TakenOver);
                            let http_ev = crate::repeat_safety::ErrorEvidence {
                                proven_not_applied: pre_resp_ev,
                                is_not_sent_connect: pre_resp_ev,
                                is_transient_transport: matches!(e, HttpGuardError::PreResponseTransport(_) | HttpGuardError::PostSendTransport(_) | HttpGuardError::Transport(_) | HttpGuardError::Timeout(_) | HttpGuardError::BodyStalled(_)),
                                is_lost_answer: matches!(e, HttpGuardError::PostSendTransport(_) | HttpGuardError::Timeout(_) | HttpGuardError::BodyStalled(_)),
                                ..Default::default()
                            };
                            shared.effect_scope.record_http_error(req_kind, &http_ev, applies);
                            match &e {
                                HttpGuardError::TakenOver => return Err(NodeError::taken_over()),
                                HttpGuardError::InvalidUrl(_) => return Err(NodeError::validation(e.to_string())),
                                HttpGuardError::Cancelled if !step_timed_out.load(Ordering::SeqCst) => {
                                    return Err(NodeError::cancelled());
                                }
                                HttpGuardError::TooManyRedirects(limit) => {
                                    last_err = Some(NodeError {
                                        error_type: "EngineError",
                                        code: std::borrow::Cow::Borrowed("CONNECTOR_API_ERROR"),
                                        message: format!("HTTP {method} {url}: too many redirects (limit: {limit})"),
                                        retryable: false,
                                        repeat_unsafe: false,
                                        user_message: None,
                                        cancelled: false,
                                        error_kind: None,
                                        retry_after_ms: None,
                                        taken_over: false,
                                        evidence: error_evidence_of_http_guard_error(&e),
                                    });
                                    break;
                                }
                                HttpGuardError::ResponseTooLarge(cap) => {
                                    // Match Node: ResponseSizeLimitError is NOT a transport error,
                                    // so executeOne wraps it as EngineError(ENGINE_VERTEX_FAILED).
                                    last_err = Some(NodeError {
                                        error_type: "EngineError",
                                        code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED"),
                                        message: format!("Response exceeded {cap} byte cap"),
                                        retryable: false,
                                        repeat_unsafe: false,
                                        user_message: None,
                                        cancelled: false,
                                        error_kind: None,
                                        retry_after_ms: None,
                                        taken_over: false,
                                        evidence: error_evidence_of_http_guard_error(&e),
                                    });
                                    break;
                                }
                                HttpGuardError::CrossOriginBodyRefused(..) | HttpGuardError::OtherOriginRefused(..) | HttpGuardError::RedirectRefused(_) => {
                                    last_err = Some(NodeError {
                                        error_type: "EngineError",
                                        code: std::borrow::Cow::Borrowed("CONNECTOR_API_ERROR"),
                                        message: e.to_string(),
                                        retryable: false,
                                        repeat_unsafe: false,
                                        user_message: None,
                                        cancelled: false,
                                        error_kind: None,
                                        retry_after_ms: None,
                                        taken_over: false,
                                        evidence: error_evidence_of_http_guard_error(&e),
                                    });
                                    break;
                                }
                                HttpGuardError::BlockedHost | HttpGuardError::InsecureHttp | HttpGuardError::InvalidHeader(_) => {
                                    last_err = Some(NodeError {
                                        error_type: "EngineError",
                                        code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED"),
                                        message: e.to_string(),
                                        retryable: false,
                                        repeat_unsafe: false,
                                        user_message: None,
                                        cancelled: false,
                                        error_kind: None,
                                        retry_after_ms: None,
                                        taken_over: false,
                                        evidence: error_evidence_of_http_guard_error(&e),
                                    });
                                    break;
                                }
                                _ => {}
                            }
                            let is_step_timeout = matches!(e, HttpGuardError::Timeout(_))
                                || (matches!(e, HttpGuardError::Cancelled) && step_timed_out.load(Ordering::SeqCst));
                            let pre_resp = matches!(e, HttpGuardError::PreResponseTransport(_));
                            let post_send = matches!(e, HttpGuardError::PostSendTransport(_));
                            let can_retry = (may_retry_ambiguous || pre_resp) && may_repeat(pre_resp);
                            let repeat_unsafe = !(may_retry_ambiguous && may_repeat(false))
                                && (post_send || is_step_timeout || matches!(e, HttpGuardError::BodyStalled(_)));
                            let detail = if is_step_timeout {
                                format!("no response within {timeout_s} s")
                            } else {
                                e.to_string()
                            };
                            let suffix = if can_retry {
                                String::new()
                            } else {
                                format!(" (not retried after this failure: {method} is not idempotent, so a retry could duplicate the effect)")
                            };
                            let msg = format!(
                                "HTTP {method} {url} failed after {attempts_made} attempt(s): {}{suffix}",
                                truncate_utf16_ellipsis(&detail, 200)
                            );
                            let user_message = if repeat_unsafe {
                                let would_repeat = can_retry || parse_error_policy(&node.data).retry_on_fail;
                                let notice = if would_repeat {
                                    NOT_REPEATED_NOTICE
                                } else {
                                    MAY_HAVE_CHANGED_NOTICE
                                };
                                Some(format!("{msg}. {notice}"))
                            } else {
                                None
                            };
                            let ev = if is_step_timeout {
                                crate::repeat_safety::ErrorEvidence {
                                    is_transient_transport: true,
                                    is_lost_answer: true,
                                    ..Default::default()
                                }
                            } else {
                                error_evidence_of_http_guard_error(&e)
                            };
                            last_err = Some(NodeError {
                                error_type: engine_error_type(can_retry, repeat_unsafe),
                                code: std::borrow::Cow::Borrowed("CONNECTOR_NETWORK_ERROR"),
                                message: msg,
                                retryable: can_retry,
                                repeat_unsafe,
                                user_message,
                                cancelled: false,
                                error_kind: if is_step_timeout { Some("timeout") } else { None },
                                retry_after_ms: None,
                                taken_over: false,
                                evidence: ev,
                            });
                            if can_retry && attempt + 1 < max_attempts {
                                let wait = http_backoff(attempt);
                                if crate::connectors::rate_limit_wait::sleep_unless_cancelled(wait, Some(&cancel_rx)).await {
                                    continue;
                                }
                                if !step_timed_out.load(Ordering::SeqCst) {
                                    return Err(NodeError::cancelled());
                                }
                            }
                            break;
                        }
                    }
                }
                if let Some(ne) = last_err {
                    return Err(ne);
                }
                let resp = last_resp.ok_or_else(|| NodeError::plain("http-request: no response received"))?;
                if resp.status < 200 || resp.status >= 300 {
                    let body_utf8 = String::from_utf8_lossy(&resp.body);
                    let preview = truncate_utf16_ellipsis(&body_utf8, 4096);
                    let transient = resp.status == 408 || resp.status >= 500;
                    let code = if resp.status == 429 {
                        "CONNECTOR_RATE_LIMITED"
                    } else if transient {
                        "CONNECTOR_NETWORK_ERROR"
                    } else {
                        "CONNECTOR_API_ERROR"
                    };
                    let is_repeatable = may_repeat(false);
                    let retryable = resp.status == 429 || (transient && is_repeatable);
                    let repeat_unsafe = !is_repeatable && !is_refusal_status(resp.status);
                    let eff_retryable = !repeat_unsafe && retryable;
                    let msg = format!(
                        "HTTP {method} {url} → {} after {attempts_made} attempts: {preview}",
                        resp.status
                    );
                    let user_message = if repeat_unsafe {
                        let would_repeat = retryable || parse_error_policy(&node.data).retry_on_fail;
                        let notice = if would_repeat {
                            NOT_REPEATED_NOTICE
                        } else {
                            MAY_HAVE_CHANGED_NOTICE
                        };
                        Some(format!("{msg}. {notice}"))
                    } else {
                        None
                    };
                    return Err(NodeError {
                        error_type: engine_error_type(eff_retryable, repeat_unsafe),
                        code: std::borrow::Cow::Borrowed(code),
                        message: msg,
                        retryable: eff_retryable,
                        repeat_unsafe,
                        user_message,
                        cancelled: false,
                        error_kind: None,
                        retry_after_ms: crate::connectors::helpers::parse_retry_after_ms(resp.headers.get("retry-after").map(String::as_str)),
                        taken_over: false,
                        evidence: error_evidence_of_http_status(resp.status),
                    });
                }
                if method == "HEAD" {
                    RawJson::literal("\"\"")
                } else {
                    let ct = resp.headers.get("content-type").map(|s| s.as_str()).unwrap_or("");
                    let text = http_request::body_text(ct, &resp.body);
                    let (json, is_answer) = match http_request::output_without_json(ct, &text) {
                        Some(output) => (output, false),
                        None => (text.strip_prefix('\u{feff}').map(str::to_string).unwrap_or(text), true),
                    };
                    let mut lease = resp.body_lease;
                    if let Some(ref mut l) = lease {
                        let _ = l.resize(json.len());
                    }
                    let snippet = if is_answer { truncate_utf16_ellipsis(&json, 200) } else { String::new() };
                    RawJson::parse_with_lease(json, opts.max_json_depth, lease).map_err(|e| {
                        if !is_answer {
                            return NodeError::plain(format!("http-request: text wrap failed: {e}"));
                        }
                        NodeError {
                            error_type: "EngineError",
                            code: std::borrow::Cow::Borrowed("CONNECTOR_API_ERROR"),
                            message: format!("HTTP {method} {url}: response had JSON Content-Type but body did not parse ({snippet})"),
                            ..NodeError::plain("")
                        }
                    })?
                }
            };
            map.insert("body".into(), body_raw);
        }
        "core.data-mapper" => {
            let source = gathered
                .raw_or_value("source", opts.max_json_depth)
                .ok_or_else(|| NodeError::plain("data-mapper: missing source"))?;
            let max_records = resolve_data_mapper_max_records(opts.data_mapper_max_records);
            let cfg_val = data.get("config").ok_or_else(|| NodeError::plain("data-mapper: missing config"))?;
            let budget_ctx = opts.memory_budget.as_ref().map(|b| (b, shared.budget_run_id));
            let upstream_llm = incoming
                .iter()
                .find(|e| e.target_handle == "llm" && edge_carries_value(e, outputs, status))
                .map(|e| e.source.as_str());
            let org_id = opts
                .org_id
                .as_deref()
                .or(snapshot.organization_id.as_deref())
                .unwrap_or("default");
            let mapper_ctx = crate::components::r2c_steps::R2cStepContext {
                flow_run_id: &snapshot.run_id,
                vertex_id: &node.id,
                organization_id: org_id,
                flow_id: opts.flow_id.as_deref(),
                session_id: opts.session_id.as_deref(),
                loop_iteration_path: parent_frame.map(|f| f.loop_iteration_path.as_str()),
                upstream_llm_vertex_id: upstream_llm,
                upstream_tool_vertex_ids: Vec::new(),
                state: &shared.r2c_state,
                witness: shared.witness,
                allow_insecure_http: opts.allow_insecure_http,
                allow_private_ips: opts.allow_private_ips,
                extra_ca_cert_der: opts.extra_ca_cert_der.as_deref(),
                cancel_rx: Some(cancel_rx.clone()),
                credential_resolver: opts.credential_resolver.as_ref(),
                tier_model_resolver: opts.tier_model_resolver.as_ref(),
                conversation_store: opts.conversation_store.as_ref(),
                budget_checker: opts.budget_checker.as_deref(),
                http_origin_rewrites: opts
                    .test_endpoint_overrides
                    .as_ref()
                    .map(|o| &o.http_origin_rewrites),
                schema_validate_timeout_ms: opts.schema_validate_timeout_ms,
                effect_scope: Some(&shared.effect_scope),
                write_guard: opts.write_guard.as_ref(),
            };
            let result = run_data_mapper_raw_async(
                &source,
                cfg_val,
                max_records,
                &mapper_ctx,
                Some(cancel_rx.clone()),
                budget_ctx,
            )
            .await
            .map_err(|e| {
                if let Some(e) = e.model_error {
                    return NodeError::from(*e);
                }
                let is_cancel = e.code == "ENGINE_CANCELLED";
                let mut ne = NodeError {
                    error_type: if e.code == "DATA_MAPPER_UNAVAILABLE" {
                        "MapperUnavailableError"
                    } else if is_cancel {
                        "CancelledError"
                    } else {
                        "EngineError"
                    },
                    code: std::borrow::Cow::Borrowed(e.code),
                    message: e.message,
                    retryable: e.retryable,
                    repeat_unsafe: false,
                    cancelled: is_cancel,
                    taken_over: false,
                    user_message: None,
                    error_kind: None,
                    retry_after_ms: None,
                    evidence: crate::repeat_safety::ErrorEvidence::default(),
                };
                if is_cancel {
                    ne.cancelled = true;
                }
                ne
            })?;
            map.insert("result".into(), result);
        }
        "core.if-then-split" => {
            let val = gathered
                .raw_or_value("data", opts.max_json_depth)
                .unwrap_or_else(|| RawJson::literal("null"));
            let pred = data.get("predicate").expect("validated predicate");
            let field = pred.get("field").and_then(|v| v.as_str()).unwrap_or("");
            let operator = pred.get("operator").and_then(|v| v.as_str()).unwrap_or("eq");
            let (matched, warning) = evaluate_predicate(&val, field, operator, pred.get("value")).map_err(|e| NodeError::plain(e.to_string()))?;
            if let Some(warning) = warning {
                shared.r2c_state.emit_log(&node.id, "warn", warning, None);
            }
            let sentinel = RawJson::literal(BRANCH_NOT_TAKEN_SENTINEL);
            if matched {
                map.insert("then".into(), val);
                map.insert("else".into(), sentinel);
            } else {
                map.insert("then".into(), sentinel);
                map.insert("else".into(), val);
            }
        }
        "core.merge" => {
            let left = gathered
                .raw_or_value("left", opts.max_json_depth)
                .ok_or_else(|| NodeError::validation("MergeComponent: missing left array"))?;
            let right = gathered
                .raw_or_value("right", opts.max_json_depth)
                .ok_or_else(|| NodeError::validation("MergeComponent: missing right array"))?;
            let mode = data.get("mode").and_then(|v| v.as_str()).unwrap_or("concat");
            let lk = data.get("leftKey").and_then(|v| v.as_str());
            let rk = data.get("rightKey").and_then(|v| v.as_str());
            let (merged, warnings) = run_merge(&left, &right, mode, lk, rk).map_err(NodeError::validation)?;
            for warning in warnings {
                shared.r2c_state.emit_log(&node.id, "warn", warning, None);
            }
            map.insert("merged".into(), merged);
        }
        "core.halt" => {
            if let Some(rv) = data.get("reason") {
                if !rv.is_null() && !rv.is_string() {
                    return Err(NodeError::validation("halt: reason must be a string"));
                }
            }
            let reason = data.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            if !reason.is_empty() {
                map.insert("__reason".into(), RawJson::literal(&format_js_string(reason)));
            }
        }
        "core.flow_return" => {
            let mut out_obj = serde_json::Map::new();
            if let Some(fields) = data.get("__fields").and_then(|v| v.as_array()) {
                for f in fields {
                    let Some(fname) = f.get("name").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if fname == "__proto__" || fname == "constructor" || fname == "prototype" {
                        continue;
                    }
                    match crate::components::triggers::parse_flow_io_field(f, data.get(fname)) {
                        Ok(Some(coerced)) => {
                            out_obj.insert(fname.to_string(), coerced);
                        }
                        Ok(None) => {}
                        Err(e) => return Err(NodeError::plain(e.to_string())),
                    }
                }
            }
            map.insert("kind".into(), RawJson::literal("\"FLOW_OUTPUTS\""));
            map.insert(
                "outputs".into(),
                RawJson::from_string(serde_json::Value::Object(out_obj).to_string(), opts.max_json_depth)
                    .map_err(|e| NodeError::plain(e.to_string()))?,
            );
        }
        "core.error-handler" => {
            let caught = gathered
                .raw_or_value("caughtError", opts.max_json_depth)
                .ok_or_else(|| NodeError::validation("ErrorHandler: caughtError is not a valid RunError"))?;
            let caught_val = caught.to_value();
            let ok_shape = caught_val.as_object().is_some_and(|o| {
                o.get("vertexId").is_some_and(|v| v.is_string())
                    && o.get("componentId").is_some_and(|v| v.is_string())
                    && o.get("errorType").is_some_and(|v| v.is_string())
                    && o.get("message").is_some_and(|v| v.is_string())
                    && o.get("timestamp").is_some_and(|v| v.is_string())
            });
            if !ok_shape {
                return Err(NodeError::validation("ErrorHandler: caughtError is not a valid RunError"));
            }
            let fb = data.get("fallbackValue").cloned().unwrap_or(serde_json::Value::Null);
            map.insert("error".into(), caught);
            map.insert("recoveredValue".into(), RawJson::from_string(fb.to_string(), opts.max_json_depth).map_err(|e| NodeError::plain(e.to_string()))?);
            map.insert("wasHandled".into(), RawJson::literal("true"));
        }
        cid if crate::components::r2c_steps::is_r2c_step(cid) => {
            let llm_handle = if cid == crate::components::r2c_steps::MEMORY_ID {
                "summarizerLlm"
            } else {
                "llm"
            };
            let upstream_llm = incoming
                .iter()
                .find(|e| e.target_handle == llm_handle && edge_carries_value(e, outputs, status))
                .map(|e| e.source.as_str());
            let org_id = opts
                .org_id
                .as_deref()
                .or(snapshot.organization_id.as_deref())
                .unwrap_or("default");
            let r2c_ctx = crate::components::r2c_steps::R2cStepContext {
                flow_run_id: &snapshot.run_id,
                vertex_id: &node.id,
                organization_id: org_id,
                flow_id: opts.flow_id.as_deref(),
                session_id: opts.session_id.as_deref(),
                loop_iteration_path: parent_frame.map(|f| f.loop_iteration_path.as_str()),
                upstream_llm_vertex_id: upstream_llm,
                upstream_tool_vertex_ids: Vec::new(),
                state: &shared.r2c_state,
                witness: shared.witness,
                allow_insecure_http: opts.allow_insecure_http,
                allow_private_ips: opts.allow_private_ips,
                extra_ca_cert_der: opts.extra_ca_cert_der.as_deref(),
                cancel_rx: Some(cancel_rx.clone()),
                credential_resolver: opts.credential_resolver.as_ref(),
                tier_model_resolver: opts.tier_model_resolver.as_ref(),
                conversation_store: opts.conversation_store.as_ref(),
                budget_checker: opts.budget_checker.as_deref(),
                http_origin_rewrites: opts
                    .test_endpoint_overrides
                    .as_ref()
                    .map(|o| &o.http_origin_rewrites),
                schema_validate_timeout_ms: opts.schema_validate_timeout_ms,
                effect_scope: Some(&shared.effect_scope),
                write_guard: opts.write_guard.as_ref(),
            };
            let out_val = crate::components::r2c_steps::dispatch_r2c_step(cid, data, &r2c_ctx)
                .await
                .map_err(NodeError::from)?;
            if let Some(out_obj) = out_val.as_object() {
                for (k, v) in out_obj {
                    let s = serde_json::to_string(v).map_err(|e| NodeError::plain(e.to_string()))?;
                    map.insert(k.clone(), RawJson::from_string(s, opts.max_json_depth).map_err(|e| NodeError::plain(e.to_string()))?);
                }
            }
        }
        cid if crate::components::r2d_steps::is_r2d_step(cid) => {
            let upstream_llm = incoming
                .iter()
                .find(|e| e.target_handle == "llm" && edge_carries_value(e, outputs, status))
                .map(|e| e.source.as_str());
            let upstream_tool_vertex_ids: Vec<String> = incoming
                .iter()
                .filter(|e| e.target_handle == "tools" && edge_carries_value(e, outputs, status))
                .map(|e| e.source.clone())
                .collect();
            let org_id = opts
                .org_id
                .as_deref()
                .or(snapshot.organization_id.as_deref())
                .unwrap_or("default");
            let r2d_ctx = crate::components::r2c_steps::R2cStepContext {
                flow_run_id: &snapshot.run_id,
                vertex_id: &node.id,
                organization_id: org_id,
                flow_id: opts.flow_id.as_deref(),
                session_id: opts.session_id.as_deref(),
                loop_iteration_path: parent_frame.map(|f| f.loop_iteration_path.as_str()),
                upstream_llm_vertex_id: upstream_llm,
                upstream_tool_vertex_ids,
                state: &shared.r2c_state,
                witness: shared.witness,
                allow_insecure_http: opts.allow_insecure_http,
                allow_private_ips: opts.allow_private_ips,
                extra_ca_cert_der: opts.extra_ca_cert_der.as_deref(),
                cancel_rx: Some(cancel_rx.clone()),
                credential_resolver: opts.credential_resolver.as_ref(),
                tier_model_resolver: opts.tier_model_resolver.as_ref(),
                conversation_store: opts.conversation_store.as_ref(),
                budget_checker: opts.budget_checker.as_deref(),
                http_origin_rewrites: opts
                    .test_endpoint_overrides
                    .as_ref()
                    .map(|o| &o.http_origin_rewrites),
                schema_validate_timeout_ms: opts.schema_validate_timeout_ms,
                effect_scope: Some(&shared.effect_scope),
                write_guard: opts.write_guard.as_ref(),
            };
            let out_val = crate::components::r2d_steps::dispatch_r2d_step(cid, data, &r2d_ctx)
                .await
                .map_err(NodeError::from)?;
            if let Some(out_obj) = out_val.as_object() {
                for (k, v) in out_obj {
                    let s = serde_json::to_string(v).map_err(|e| NodeError::plain(e.to_string()))?;
                    map.insert(k.clone(), RawJson::from_string(s, opts.max_json_depth).map_err(|e| NodeError::plain(e.to_string()))?);
                }
            }
        }
        cid if crate::components::r2b_steps::is_r2b_step(cid) => {
            let org_id = opts
                .org_id
                .as_deref()
                .or(snapshot.organization_id.as_deref())
                .unwrap_or("default");
            let r2b_ctx = crate::components::r2b_steps::R2bStepContext {
                flow_run_id: &snapshot.run_id,
                organization_id: org_id,
                vertex_id: &node.id,
                creds: &snapshot.creds,
                witness: shared.witness,
                allow_insecure_http: opts.allow_insecure_http,
                allow_private_ips: opts.allow_private_ips,
                extra_ca_cert_der: opts.extra_ca_cert_der.as_deref(),
                cancel_rx: Some(cancel_rx.clone()),
                write_guard: opts.write_guard.as_ref(),
                credential_resolver: opts.credential_resolver.as_ref(),
                effect_scope: Some(&shared.effect_scope),
                test_endpoint_overrides: opts.test_endpoint_overrides.as_ref(),
            };
            let out_val = crate::components::r2b_steps::dispatch_r2b_step(cid, data, &r2b_ctx)
                .await
                .map_err(|e| {
                    let repeat_unsafe = !shared
                        .effect_scope
                        .may_repeat_after(&e.evidence, crate::repeat_safety::RepeatWhen::Later);
                    let eff_retryable = !repeat_unsafe && e.retryable;
                    NodeError {
                        error_type: if e.evidence.input_refused {
                            "EngineValidationError"
                        } else {
                            engine_error_type(eff_retryable, repeat_unsafe)
                        },
                        code: if e.evidence.input_refused {
                            std::borrow::Cow::Borrowed("ENGINE_VALIDATION_FAILED")
                        } else if e.cancelled {
                            std::borrow::Cow::Borrowed("ENGINE_CANCELLED")
                        } else if let Some(c) = e.code {
                            std::borrow::Cow::Borrowed(c)
                        } else {
                            std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED")
                        },
                        message: e.message.clone(),
                        retryable: eff_retryable,
                        repeat_unsafe,
                        user_message: Some(e.message),
                        cancelled: e.cancelled,
                        error_kind: None,
                        retry_after_ms: e.retry_after_ms,
                        taken_over: e.taken_over,
                        evidence: e.evidence,
                    }
                })?;
            if let Some(out_obj) = out_val.as_object() {
                for (k, v) in out_obj {
                    let s = serde_json::to_string(v).map_err(|e| NodeError::plain(e.to_string()))?;
                    map.insert(k.clone(), RawJson::from_string(s, opts.max_json_depth).map_err(|e| NodeError::plain(e.to_string()))?);
                }
            }
        }
        cid if crate::components::r2a_steps::is_r2a_step(cid) => {
            let org_id = opts
                .org_id
                .as_deref()
                .or(snapshot.organization_id.as_deref())
                .unwrap_or("default");
            let r2a_ctx = crate::components::r2a_steps::R2aStepContext {
                flow_run_id: &snapshot.run_id,
                organization_id: org_id,
                vertex_id: &node.id,
                creds: &snapshot.creds,
                witness: shared.witness,
                allow_insecure_http: opts.allow_insecure_http,
                allow_private_ips: opts.allow_private_ips,
                extra_ca_cert_der: opts.extra_ca_cert_der.as_deref(),
                cancel_rx: Some(cancel_rx.clone()),
                artifact_store: opts.artifact_store.as_ref(),
                recorded_artifacts: Some(&shared.recorded_artifacts),
                write_guard: opts.write_guard.as_ref(),
                credential_resolver: opts.credential_resolver.as_ref(),
                effect_scope: Some(&shared.effect_scope),
                test_endpoint_overrides: opts.test_endpoint_overrides.as_ref(),
            };
            let out_val = crate::components::r2a_steps::dispatch_r2a_step(cid, data, &r2a_ctx)
                .await
                .map_err(|e| {
                    let repeat_unsafe = !shared
                        .effect_scope
                        .may_repeat_after(&e.evidence, crate::repeat_safety::RepeatWhen::Later);
                    let eff_retryable = !repeat_unsafe && e.retryable;
                    NodeError {
                        error_type: if e.evidence.input_refused {
                            "EngineValidationError"
                        } else {
                            engine_error_type(eff_retryable, repeat_unsafe)
                        },
                        code: if e.evidence.input_refused {
                            std::borrow::Cow::Borrowed("ENGINE_VALIDATION_FAILED")
                        } else if e.cancelled {
                            std::borrow::Cow::Borrowed("ENGINE_CANCELLED")
                        } else if let Some(c) = e.code {
                            std::borrow::Cow::Borrowed(c)
                        } else {
                            std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED")
                        },
                        message: e.message.clone(),
                        retryable: !repeat_unsafe && e.retryable,
                        repeat_unsafe,
                        user_message: Some(e.message),
                        cancelled: e.cancelled,
                        error_kind: None,
                        retry_after_ms: e.retry_after_ms,
                        taken_over: e.taken_over,
                        evidence: e.evidence,
                    }
                })?;
            if let Some(out_obj) = out_val.as_object() {
                for (k, v) in out_obj {
                    let s = serde_json::to_string(v).map_err(|e| NodeError::plain(e.to_string()))?;
                    map.insert(k.clone(), RawJson::from_string(s, opts.max_json_depth).map_err(|e| NodeError::plain(e.to_string()))?);
                }
            }
        }
        "core.image-resize" => {
            let out_val = crate::components::image_resize::run_image_resize(
                data,
                Some(shared.run_cancel_rx.clone()),
            )
            .await
            .map_err(|e| {
                if *shared.run_cancel_rx.borrow() {
                    NodeError::cancelled()
                } else {
                    NodeError::plain(e)
                }
            })?;
            if let Some(out_obj) = out_val.as_object() {
                for (k, v) in out_obj {
                    let s = serde_json::to_string(v).map_err(|e| NodeError::plain(e.to_string()))?;
                    map.insert(k.clone(), RawJson::from_string(s, opts.max_json_depth).map_err(|e| NodeError::plain(e.to_string()))?);
                }
            }
        }
        cid if crate::components::core_steps::is_core_step(cid) => {
            let res = crate::components::core_steps::dispatch_core_step(
                cid,
                data,
                Some(shared.run_cancel_rx.clone()),
                opts.memory_budget.as_ref().map(|budget| (Arc::clone(budget), shared.budget_run_id)),
                opts.schema_validate_timeout_ms,
            )
            .await
            .map_err(|e| {
                if *shared.run_cancel_rx.borrow() || e == "delay aborted" {
                    NodeError::cancelled()
                } else {
                    NodeError::plain(e)
                }
            })?;
            for (level, message) in res.warnings.into_iter().map(|warning| ("warn".to_string(), warning)).chain(res.log_entry) {
                shared.r2c_state.emit_log(&node.id, &level, message, None);
            }
            if let Some(out_obj) = res.outputs.as_object() {
                for (k, v) in out_obj {
                    let s = serde_json::to_string(v).map_err(|e| NodeError::plain(e.to_string()))?;
                    map.insert(k.clone(), RawJson::from_string(s, opts.max_json_depth).map_err(|e| NodeError::plain(e.to_string()))?);
                }
            }
        }
        "core.loop" => {
            if loop_depth + 1 > MAX_LOOP_NESTING_DEPTH {
                return Err(NodeError {
                    error_type: "LoopExecutorError",
                    code: std::borrow::Cow::Borrowed("NESTING_CAP_EXCEEDED"),
                    message: format!("Loop nesting depth {} exceeds cap {MAX_LOOP_NESTING_DEPTH}", loop_depth + 1),
                    retryable: false,
                    repeat_unsafe: false,
                    user_message: None,
                    cancelled: false,
                    error_kind: None,
                    retry_after_ms: None,
                    taken_over: false,
                    evidence: crate::repeat_safety::ErrorEvidence::default(),
                });
            }
            let items_val = gathered
                .raw_or_value("items", opts.max_json_depth)
                .ok_or_else(|| NodeError::plain("Loop: items did not resolve to an array (got undefined)"))?;
            let items_path = data.get("itemsPath").and_then(|v| v.as_str()).unwrap_or("");
            let error_mode = data.get("errorMode").and_then(|v| v.as_str()).unwrap_or("fail-fast");
            let end_id = data.get("endVertexId").and_then(|v| v.as_str()).unwrap_or("");
            let concurrency = data
                .get("concurrency")
                .and_then(|v| v.as_f64())
                .map(|f| (f.trunc() as isize).clamp(1, 10) as usize)
                .unwrap_or(1);

            let arr = if items_path.is_empty() {
                items_val
            } else {
                crate::paths::dot_path_raw(&items_val, items_path)
                    .map_err(|e| NodeError::plain(e.to_string()))?
                    .ok_or_else(|| NodeError::plain(format!("Loop: itemsPath '{items_path}' did not resolve to an array (got undefined)")))?
            };
            if arr.kind() != JsonKind::Array {
                let what = if items_path.is_empty() { "items".to_string() } else { format!("itemsPath '{items_path}'") };
                let got = match arr.kind() {
                    JsonKind::Null => "null",
                    JsonKind::Bool => "boolean",
                    JsonKind::Number => "number",
                    JsonKind::String => "string",
                    JsonKind::Array | JsonKind::Object => "object",
                };
                return Err(NodeError::plain(format!("Loop: {what} did not resolve to an array (got {got})")));
            }
            let max_loop_items = resolve_max_loop_items();
            let mut items_vec = Vec::new();
            let mut total_count = 0usize;
            let mut it = arr.iter_array().map_err(|e| NodeError::plain(e.to_string()))?;
            while let Some(item) = it.next_item().map_err(|e| NodeError::plain(e.to_string()))? {
                total_count += 1;
                if items_vec.len() < max_loop_items {
                    items_vec.push(item);
                }
            }
            if total_count > max_loop_items {
                return Err(NodeError {
                    error_type: "LoopExecutorError",
                    code: std::borrow::Cow::Borrowed("ITEM_CAP_EXCEEDED"),
                    message: format!("Loop input has {total_count} items, exceeding RUNNER_MAX_LOOP_ITEMS={max_loop_items}"),
                    retryable: false,
                    repeat_unsafe: false,
                    user_message: None,
                    cancelled: false,
                    error_kind: None,
                    retry_after_ms: None,
                    taken_over: false,
                    evidence: crate::repeat_safety::ErrorEvidence::default(),
                });
            }
            let total = items_vec.len();
            let body_graph = scope_graph
                .for_body(&node.id, end_id, &snapshot.nodes, &snapshot.edges)
                .map_err(|e| NodeError {
                    error_type: "EngineError",
                    code: std::borrow::Cow::Borrowed(e.code),
                    message: e.message,
                    retryable: false,
                    repeat_unsafe: false,
                    user_message: None,
                    cancelled: false,
                    error_kind: None,
                    retry_after_ms: None,
                    taken_over: false,
                    evidence: crate::repeat_safety::ErrorEvidence {
                        proven_not_applied: true,
                        ..Default::default()
                    },
                })?;
            if total == 0 {
                shared.r2c_state.emit_log(&node.id, "info", "Loop received 0 items; skipping body.", None);
                map.insert("item".into(), RawJson::literal(BRANCH_NOT_TAKEN_SENTINEL));
                map.insert("done".into(), RawJson::literal(r#"{"results":[],"errors":[],"cancelled":false}"#));
                return Ok(map);
            }

            // Compute body source vertices once (loop-executor.ts:360-362):
            // steps that run in this body and have no incoming edge from another body step.
            let body_source_ids: Vec<String> = body_graph
                .vertices()
                .iter()
                .filter(|vid| {
                    body_graph.runs_here(vid)
                        && body_graph
                            .incoming_edge_indices(vid)
                            .iter()
                            .all(|&eidx| body_graph.is_outside(&snapshot.edges[eidx].source))
                })
                .cloned()
                .collect();
            let body_nodes: Vec<&SnapshotNode> = {
                let bset: HashSet<&str> = body_graph.vertices().iter().map(String::as_str).collect();
                snapshot.nodes.iter().filter(|n| bset.contains(n.id.as_str())).collect()
            };
            let (outside_eb, outside_si) =
                outside_state_for(&body_graph, &body_nodes, &snapshot.edges, status, scope_error_branches, scope_stand_ins);
            let kept_of_items = shared.kept.part();
            let _kept_items_guard = KeptCloseGuard(kept_of_items.clone());

            if concurrency == 1 {
                let mut results_json = String::from("[");
                let mut errors_json = String::from("[");
                let mut err_count = 0usize;
                let mut loop_cancelled = false;

                for (idx, item) in items_vec.into_iter().enumerate() {
                    let iter_path = match parent_frame {
                        Some(pf) => format!("{}.{}", pf.loop_iteration_path, idx),
                        None => idx.to_string(),
                    };
                    if *shared.run_cancel_rx.borrow() {
                        loop_cancelled = true;
                        events.push(RunEvent {
                            event_type: "loop-iteration-finished".to_string(),
                            run_id: snapshot.run_id.clone(),
                            vertex_id: None,
                            ts: (opts.clock)(),
                            status: Some("CANCELLED".to_string()),
                            reason: None,
                            reused_from_run_id: None,
                            error: None,
                            loop_vertex_id: Some(node.id.clone()),
                            iteration_index: Some(idx),
                            iteration_total: Some(total),
                            loop_iteration_path: Some(iter_path),
                            attempt: None,
                            max_tries: None,
                            output_summary: None,
                            usage: None,
                            dropped_usage: None,
                            category: "terminal",
                        });
                        if idx > 0 {
                            results_json.push(',');
                        }
                        results_json.push_str("null");
                        continue;
                    }
                    let tpl_item = crate::raw_json::parse_json_value_bounded(item.as_str(), opts.max_json_depth).unwrap_or(serde_json::Value::Null);
                    let mut seed_inputs: HashMap<String, serde_json::Value> = HashMap::with_capacity(body_source_ids.len());
                    if !body_source_ids.is_empty() {
                        let seed_val = serde_json::json!({ "item": tpl_item, "index": idx, "total": total });
                        for vid in &body_source_ids {
                            seed_inputs.insert(vid.clone(), seed_val.clone());
                        }
                    }
                    let frame = LoopFrame {
                        loop_vertex_id: node.id.clone(),
                        iteration_index: idx,
                        iteration_total: total,
                        loop_iteration_path: iter_path.clone(),
                        tpl_frame: LoopFrameRef {
                            item: tpl_item,
                            index: idx,
                            total,
                            loop_vertex_id: node.id.clone(),
                            parent: parent_frame.map(|pf| Box::new(pf.tpl_frame.clone())),
                        },
                    };
                    events.push(RunEvent {
                        event_type: "loop-iteration-started".to_string(),
                        run_id: snapshot.run_id.clone(),
                        vertex_id: None,
                        ts: (opts.clock)(),
                        status: None,
                        reason: None,
                        reused_from_run_id: None,
                        error: None,
                        loop_vertex_id: Some(node.id.clone()),
                        iteration_index: Some(idx),
                        iteration_total: Some(total),
                        loop_iteration_path: Some(iter_path.clone()),
                        attempt: None,
                        max_tries: None,
                        output_summary: None,
                        usage: None,
                        dropped_usage: None,
                        category: "terminal",
                    });

                    let mut iter_base_outputs = outputs.clone();
                    let mut loop_seed = BTreeMap::new();
                    loop_seed.insert("item".to_string(), item);
                    loop_seed.insert("done".to_string(), RawJson::literal(BRANCH_NOT_TAKEN_SENTINEL));
                    iter_base_outputs.insert(node.id.clone(), loop_seed);
                    let mut iter_base_status = status.clone();
                    iter_base_status.insert(node.id.clone(), VertexStatus::Built);

                    let iter_kept = kept_of_items.part();
                    let iter_kept_guard = KeptCloseGuard(iter_kept.clone());
                    let iter_shared = SharedRunCtx {
                        snapshot: shared.snapshot,
                        prepared_replies: shared.prepared_replies,
                        opts: shared.opts,
                        witness: shared.witness,
                        attempt_counters: shared.attempt_counters,
                        secret_set: shared.secret_set,
                        made_again: shared.made_again,
                        run_started_at: shared.run_started_at.clone(),
                        run_cancel_rx: shared.run_cancel_rx.clone(),
                        budget_run_id: shared.budget_run_id,
                        recorded_artifacts: Arc::clone(&shared.recorded_artifacts),
                        r2c_state: Arc::clone(&shared.r2c_state),
                        live_secrets: Arc::clone(&shared.live_secrets),
                        failures: Arc::clone(&shared.failures),
                        unsafe_steps: Arc::clone(&shared.unsafe_steps),
                        masked_seeds: Arc::clone(&shared.masked_seeds),
                        reduced_outputs: Arc::clone(&shared.reduced_outputs),
                        taken_over: Arc::clone(&shared.taken_over),
                        effect_scope: Arc::clone(&shared.effect_scope),
                        kept: iter_kept,
                    };
                    let body_outcome = telemetry::iteration_span(idx).around(Box::pin(execute_scope(
                        &iter_shared,
                        &body_graph,
                        &iter_base_outputs,
                        &iter_base_status,
                        &outside_eb,
                        &outside_si,
                        if seed_inputs.is_empty() { None } else { Some(&seed_inputs) },
                        events,
                        Some(&frame),
                        false,
                        loop_depth + 1,
                    )))
                    .await;
                    drop(iter_kept_guard);
                    if let Some(ril) = ran_in_loop {
                        ril.lock().expect("ran_in_loop lock").extend(body_outcome.ran);
                    }

                    if idx > 0 {
                        results_json.push(',');
                    }
                    let mut fail_iter_with = |err_summary: ErrorSummary, retry_after_ms: Option<u64>| -> Result<&'static str, NodeError> {
                        if error_mode == "fail-fast" {
                            events.push(RunEvent {
                                event_type: "loop-iteration-finished".to_string(),
                                run_id: snapshot.run_id.clone(),
                                vertex_id: None,
                                ts: (opts.clock)(),
                                status: Some("FAILED".to_string()),
                                reason: None,
                                reused_from_run_id: None,
                                error: None,
                                loop_vertex_id: Some(node.id.clone()),
                                iteration_index: Some(idx),
                                iteration_total: Some(total),
                                loop_iteration_path: Some(iter_path.clone()),
                                attempt: None,
                                max_tries: None,
                                output_summary: None,
                                usage: None,
                                dropped_usage: None,
                                category: "terminal",
                            });
                            for rem in (idx + 1)..total {
                                let rem_path = match parent_frame {
                                    Some(pf) => format!("{}.{}", pf.loop_iteration_path, rem),
                                    None => rem.to_string(),
                                };
                                events.push(RunEvent {
                                    event_type: "loop-iteration-finished".to_string(),
                                    run_id: snapshot.run_id.clone(),
                                    vertex_id: None,
                                    ts: (opts.clock)(),
                                    status: Some("CANCELLED".to_string()),
                                    reason: None,
                                    reused_from_run_id: None,
                                    error: None,
                                    loop_vertex_id: Some(node.id.clone()),
                                    iteration_index: Some(rem),
                                    iteration_total: Some(total),
                                    loop_iteration_path: Some(rem_path),
                                    attempt: None,
                                    max_tries: None,
                                    output_summary: None,
                                    usage: None,
                                    dropped_usage: None,
                                    category: "terminal",
                                });
                            }
                            return Err(NodeError {
                                error_type: "LoopExecutorError",
                                code: std::borrow::Cow::Borrowed("FAIL_FAST_ABORTED"),
                                message: format!("{}: {}", err_summary.error_type, err_summary.message),
                                retryable: err_summary.retryable,
                                repeat_unsafe: false,
                                user_message: err_summary.user_message,
                                cancelled: false,
                                error_kind: None,
                                retry_after_ms,
                                taken_over: false,
                                evidence: crate::repeat_safety::ErrorEvidence::default(),
                            });
                        }
                        results_json.push_str("null");
                        if err_count > 0 {
                            errors_json.push(',');
                        }
                        errors_json.push_str(&serde_json::json!({ "index": idx, "error": err_summary }).to_string());
                        err_count += 1;
                        Ok("FAILED")
                    };
                    let iter_status = if body_outcome.cancelled {
                        loop_cancelled = true;
                        results_json.push_str("null");
                        "CANCELLED"
                    } else if body_outcome.failed {
                        let err_summary = body_outcome.first_error_summary.unwrap_or(ErrorSummary {
                            error_type: "EngineError".into(),
                            code: Some("ENGINE_VERTEX_FAILED".into()),
                            message: "iteration failed".into(),
                            retryable: false,
                            user_message: None,
                        });
                        fail_iter_with(err_summary, body_outcome.first_error_retry_after_ms)?
                    } else if let Some(hvid) = body_outcome.halt_vertex_id {
                        let halted_obj = match body_outcome.halt_reason {
                            Some(r) => serde_json::json!({ "halted": true, "step": hvid, "reason": r }),
                            None => serde_json::json!({ "halted": true, "step": hvid }),
                        };
                        let halted_raw = RawJson::from_string(halted_obj.to_string(), opts.max_json_depth)
                            .unwrap_or_else(|_| RawJson::literal("null"));
                        if let Err(kerr) = kept_of_items.try_add_raw(end_id, &halted_raw) {
                            let summary = error_summary_of(&kerr, shared.secret_set);
                            if kerr.repeat_unsafe {
                                shared.effect_scope.note_write_applied();
                            }
                            fail_iter_with(summary, None)?
                        } else {
                            results_json.push_str(halted_raw.as_str());
                            "BUILT"
                        }
                    } else {
                        let mut body_result: Option<RawJson> = None;
                        for e in &snapshot.edges {
                            if e.target == end_id && e.target_handle == "bodyResult" {
                                if let Some(up) = body_outcome.outputs.get(&e.source) {
                                    if let Some(val) = up.get(&e.source_handle) {
                                        if val.as_str() != BRANCH_NOT_TAKEN_SENTINEL {
                                            body_result = Some(val.clone());
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        let br = body_result.unwrap_or_else(|| RawJson::literal("null"));
                        if let Err(kerr) = kept_of_items.try_add_raw(end_id, &br) {
                            let summary = error_summary_of(&kerr, shared.secret_set);
                            if kerr.repeat_unsafe {
                                shared.effect_scope.note_write_applied();
                            }
                            fail_iter_with(summary, None)?
                        } else {
                            results_json.push_str(br.as_str());
                            "BUILT"
                        }
                    };

                    events.push(RunEvent {
                        event_type: "loop-iteration-finished".to_string(),
                        run_id: snapshot.run_id.clone(),
                        vertex_id: None,
                        ts: (opts.clock)(),
                        status: Some(iter_status.to_string()),
                        reason: None,
                        reused_from_run_id: None,
                        error: None,
                        loop_vertex_id: Some(node.id.clone()),
                        iteration_index: Some(idx),
                        iteration_total: Some(total),
                        loop_iteration_path: Some(iter_path),
                        attempt: None,
                        max_tries: None,
                        output_summary: None,
                        usage: None,
                        dropped_usage: None,
                        category: "terminal",
                    });
                }
                results_json.push(']');
                errors_json.push(']');
                let done_json = format!(r#"{{"results":{results_json},"errors":{errors_json},"cancelled":{loop_cancelled}}}"#);
                let done_lease = opts
                    .memory_budget
                    .as_ref()
                    .and_then(|b| b.try_alloc(shared.budget_run_id, done_json.len()).ok());
                map.insert("item".into(), RawJson::literal(BRANCH_NOT_TAKEN_SENTINEL));
                map.insert("done".into(), RawJson::parse_with_lease(done_json, opts.max_json_depth, done_lease).map_err(|e| NodeError::plain(e.to_string()))?);
            } else {
                // E2: Concurrent worker pool matching `LoopExecutor.runLoop` (`concurrency: 2..=10`).
                let sem = Arc::new(Semaphore::new(concurrency));
                let next_idx = Arc::new(AtomicUsize::new(0));
                let halted = Arc::new(AtomicBool::new(false));
                let cancelled_flag = Arc::new(AtomicBool::new(false));
                let first_fatal: Arc<Mutex<Option<NodeError>>> = Arc::new(Mutex::new(None));
                let results_slots: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec!["null".to_string(); total]));
                let errors_slots: Arc<Mutex<Vec<(usize, ErrorSummary)>>> = Arc::new(Mutex::new(Vec::new()));
                let iter_events: Arc<Mutex<Vec<RunEvent>>> = Arc::new(Mutex::new(Vec::new()));
                let items_arc = Arc::new(items_vec);
                let worker_count = concurrency.min(total);
                let mut set = JoinSet::new();

                for _ in 0..worker_count {
                    let sem = Arc::clone(&sem);
                    let next_idx = Arc::clone(&next_idx);
                    let halted = Arc::clone(&halted);
                    let cancelled_flag = Arc::clone(&cancelled_flag);
                    let first_fatal = Arc::clone(&first_fatal);
                    let results_slots = Arc::clone(&results_slots);
                    let errors_slots = Arc::clone(&errors_slots);
                    let iter_events = Arc::clone(&iter_events);
                    let items_arc = Arc::clone(&items_arc);
                    let snap_c = snapshot.clone();
                    let rep_c = prepared_replies.clone();
                    let witness_c = witness.clone();
                    let ac_c = Arc::clone(attempt_counters);
                    let base_out_c = outputs.clone();
                    let base_stat_c = status.clone();
                    let body_graph_c = body_graph.clone();
                    let body_src_c = body_source_ids.clone();
                    let out_eb_c = outside_eb.clone();
                    let out_si_c = outside_si.clone();
                    let kept_items_c = kept_of_items.clone();
                    let ril_c = ran_in_loop.cloned();
                    let loop_id_c = node.id.clone();
                    let end_id_c = end_id.to_string();
                    let em_c = error_mode.to_string();
                    let p_path = parent_frame.map(|pf| pf.loop_iteration_path.clone());
                    let p_tpl = parent_frame.map(|pf| pf.tpl_frame.clone());
                    let crx_c = shared.run_cancel_rx.clone();
                    let started_c = shared.run_started_at.clone();
                    let max_resp = opts.max_response_bytes;
                    let max_depth = opts.max_json_depth;
                    let allow_http = opts.allow_insecure_http;
                    let allow_priv = opts.allow_private_ips;
                    let ca = opts.extra_ca_cert_der.clone();
                    let stall = opts.body_stall_timeout;
                    let descs = opts.connector_descs.clone();
                    let collect = opts.collect_events;
                    let step_to = opts.step_timeout_ms;
                    let clock_c = Arc::clone(&opts.clock);
                    let secrets_list = snapshot.secrets.clone();
                    let secret_set_c = shared.secret_set.clone();
                    let mb_c = opts.memory_budget.clone();
                    let org_c = opts.org_id.clone();
                    let flow_c = opts.flow_id.clone();
                    let sess_c = opts.session_id.clone();
                    let dm_cap_c = opts.data_mapper_max_records;
                    let kept_cap_c = opts.run_kept_results_max_mb;
                    let ev_cb_c = opts.event_callback.clone();
                    let art_store_c = opts.artifact_store.clone();
                    let wg_c = opts.write_guard.clone();
                    let cred_c = opts.credential_resolver.clone();
                    let tier_c = opts.tier_model_resolver.clone();
                    let breaker_c = opts.circuit_breaker.clone();
                    let on_agent = opts.on_customer_agent;
            let schema_ms = opts.schema_validate_timeout_ms;
                    let conv_c = opts.conversation_store.clone();
                    let _vp_c = opts.vertex_payload_sink.clone();
                    let rl_c = opts.rate_limiter.clone();
                    let sv_c = opts.secret_values_by_ref_id.clone();
                    let si_c = opts.secret_inputs_by_component.clone();
                    let actor_c = opts.actor_user_id.clone();
                    let tf_c = opts.trigger_event_filters.clone();
                    let bc_c = opts.budget_checker.clone();
                    let cbc_c = opts.content_block_callback.clone();
                    let lsc_c = opts.log_stream_callback.clone();
                    let vlc_c = opts.vertex_log_callback.clone();
                    let teo_c = opts.test_endpoint_overrides.clone();
                    let tor_c = opts.test_origin_rewrites.clone();
                    let rec_arts_c = Arc::clone(&shared.recorded_artifacts);
            let r2c_c = Arc::clone(&shared.r2c_state);
                    let live_sec_c = Arc::clone(&shared.live_secrets);
                    let fail_c = Arc::clone(&shared.failures);
                    let unsafe_c = Arc::clone(&shared.unsafe_steps);
                    let masked_c = Arc::clone(&shared.masked_seeds);
                    let reduced_c = Arc::clone(&shared.reduced_outputs);
                    let to_c = Arc::clone(&shared.taken_over);
                    let loop_scope_c = Arc::clone(&shared.effect_scope);
                    let brid_c = shared.budget_run_id;

                    set.spawn(telemetry::here().around(async move {
                        let local_opts = EngineOptions {
                            on_customer_agent: on_agent,
                    schema_validate_timeout_ms: schema_ms,
                            max_json_depth: max_depth,
                            max_response_bytes: max_resp,
                            allow_insecure_http: allow_http,
                            allow_private_ips: allow_priv,
                            extra_ca_cert_der: ca,
                            body_stall_timeout: stall,
                            collect_events: collect,
                            clock: clock_c,
                            connector_descs: descs,
                            cancel_rx: Some(crx_c.clone()),
                            run_timeout_ms: None,
                            step_timeout_ms: step_to,
                            parallel_branches: false,
                            memory_budget: mb_c,
                            org_id: org_c,
                            flow_id: flow_c,
                            session_id: sess_c,
                            data_mapper_max_records: dm_cap_c,
                            run_kept_results_max_mb: kept_cap_c,
                            event_callback: ev_cb_c,
                            artifact_store: art_store_c,
                            write_guard: wg_c,
                            credential_resolver: cred_c,
                            tier_model_resolver: tier_c,
                            circuit_breaker: breaker_c,
                            budget_checker: bc_c,
                            content_block_callback: cbc_c,
                            log_stream_callback: lsc_c,
                            vertex_log_callback: vlc_c,
                            conversation_store: conv_c,
                            vertex_payload_sink: None,
                            rate_limiter: rl_c,
                            secret_values_by_ref_id: sv_c,
                            secret_inputs_by_component: si_c,
                            actor_user_id: actor_c,
                            trigger_event_filters: tf_c,
                            run_secrets: None,
                            effect_scope: None,
                            live_outputs: None,
                            test_endpoint_overrides: teo_c,
                            test_origin_rewrites: tor_c,
                        };
                        let mut local_secrets = SecretTexts::default();
                        for s in &secrets_list {
                            local_secrets.add_stored(s);
                        }
                        let local_shared = SharedRunCtx {
                            snapshot: &snap_c,
                            prepared_replies: &rep_c,
                            opts: &local_opts,
                            witness: &witness_c,
                            attempt_counters: &ac_c,
                            secret_set: &secret_set_c,
                            made_again: &HashSet::new(),
                            run_started_at: started_c,
                            run_cancel_rx: crx_c.clone(),
                            budget_run_id: brid_c,
                            recorded_artifacts: rec_arts_c,
                    r2c_state: r2c_c,
                            live_secrets: live_sec_c,
                            failures: fail_c,
                            unsafe_steps: unsafe_c,
                            masked_seeds: masked_c,
                            reduced_outputs: reduced_c,
                            taken_over: to_c,
                            effect_scope: loop_scope_c,
                            kept: kept_items_c.clone(),
                        };

                        loop {
                            let idx = next_idx.fetch_add(1, Ordering::SeqCst);
                            if idx >= total {
                                break;
                            }
                            let iter_path = match p_path {
                                Some(ref pp) => format!("{pp}.{idx}"),
                                None => idx.to_string(),
                            };
                            if *crx_c.borrow() || halted.load(Ordering::SeqCst) {
                                cancelled_flag.store(true, Ordering::SeqCst);
                                let ev = RunEvent {
                                    event_type: "loop-iteration-finished".to_string(),
                                    run_id: snap_c.run_id.clone(),
                                    vertex_id: None,
                                    ts: (local_opts.clock)(),
                                    status: Some("CANCELLED".to_string()),
                                    reason: None,
                                    reused_from_run_id: None,
                                    error: None,
                                    loop_vertex_id: Some(loop_id_c.clone()),
                                    iteration_index: Some(idx),
                                    iteration_total: Some(total),
                                    loop_iteration_path: Some(iter_path),
                                    attempt: None,
                                    max_tries: None,
                                    output_summary: None,
                                    usage: None,
                                    dropped_usage: None,
                                    category: "terminal",
                                };
                                if let Some(ref cb) = local_opts.event_callback {
                                    cb(&ev);
                                }
                                if collect {
                                    iter_events.lock().unwrap().push(ev);
                                }
                                continue;
                            }
                            let _permit = sem.acquire().await.expect("semaphore");
                            if *crx_c.borrow() || halted.load(Ordering::SeqCst) {
                                cancelled_flag.store(true, Ordering::SeqCst);
                                let ev = RunEvent {
                                    event_type: "loop-iteration-finished".to_string(),
                                    run_id: snap_c.run_id.clone(),
                                    vertex_id: None,
                                    ts: (local_opts.clock)(),
                                    status: Some("CANCELLED".to_string()),
                                    reason: None,
                                    reused_from_run_id: None,
                                    error: None,
                                    loop_vertex_id: Some(loop_id_c.clone()),
                                    iteration_index: Some(idx),
                                    iteration_total: Some(total),
                                    loop_iteration_path: Some(iter_path),
                                    attempt: None,
                                    max_tries: None,
                                    output_summary: None,
                                    usage: None,
                                    dropped_usage: None,
                                    category: "terminal",
                                };
                                if let Some(ref cb) = local_opts.event_callback {
                                    cb(&ev);
                                }
                                if collect {
                                    iter_events.lock().unwrap().push(ev);
                                }
                                continue;
                            }
                            let item = items_arc[idx].clone();
                            let tpl_item = crate::raw_json::parse_json_value_bounded(item.as_str(), local_opts.max_json_depth).unwrap_or(serde_json::Value::Null);
                            let mut seed_inputs: HashMap<String, serde_json::Value> = HashMap::with_capacity(body_src_c.len());
                            if !body_src_c.is_empty() {
                                let seed_val = serde_json::json!({ "item": tpl_item, "index": idx, "total": total });
                                for vid in &body_src_c {
                                    seed_inputs.insert(vid.clone(), seed_val.clone());
                                }
                            }
                            let frame = LoopFrame {
                                loop_vertex_id: loop_id_c.clone(),
                                iteration_index: idx,
                                iteration_total: total,
                                loop_iteration_path: iter_path.clone(),
                                tpl_frame: LoopFrameRef {
                                    item: tpl_item,
                                    index: idx,
                                    total,
                                    loop_vertex_id: loop_id_c.clone(),
                                    parent: p_tpl.clone().map(Box::new),
                                },
                            };
                            let mut local_ev = EventSink::new_with_callback(collect, local_opts.event_callback.clone());
                            local_ev.push(RunEvent {
                                event_type: "loop-iteration-started".to_string(),
                                run_id: snap_c.run_id.clone(),
                                vertex_id: None,
                                ts: (local_opts.clock)(),
                                status: None,
                                reason: None,
                                reused_from_run_id: None,
                                error: None,
                                loop_vertex_id: Some(loop_id_c.clone()),
                                iteration_index: Some(idx),
                                iteration_total: Some(total),
                                loop_iteration_path: Some(iter_path.clone()),
                                attempt: None,
                                max_tries: None,
                                output_summary: None,
                                usage: None,
                                dropped_usage: None,
                                category: "terminal",
                            });
                            let mut iter_out = base_out_c.clone();
                            let mut seed = BTreeMap::new();
                            seed.insert("item".to_string(), item);
                            seed.insert("done".to_string(), RawJson::literal(BRANCH_NOT_TAKEN_SENTINEL));
                            iter_out.insert(loop_id_c.clone(), seed);
                            let mut iter_stat = base_stat_c.clone();
                            iter_stat.insert(loop_id_c.clone(), VertexStatus::Built);

                            let iter_kept = kept_items_c.part();
                            let iter_kept_guard = KeptCloseGuard(iter_kept.clone());
                            let iter_shared = SharedRunCtx {
                                snapshot: local_shared.snapshot,
                                prepared_replies: local_shared.prepared_replies,
                                opts: local_shared.opts,
                                witness: local_shared.witness,
                                attempt_counters: local_shared.attempt_counters,
                                secret_set: local_shared.secret_set,
                                made_again: local_shared.made_again,
                                run_started_at: local_shared.run_started_at.clone(),
                                run_cancel_rx: local_shared.run_cancel_rx.clone(),
                                budget_run_id: local_shared.budget_run_id,
                                recorded_artifacts: Arc::clone(&local_shared.recorded_artifacts),
                                r2c_state: Arc::clone(&local_shared.r2c_state),
                                live_secrets: Arc::clone(&local_shared.live_secrets),
                                failures: Arc::clone(&local_shared.failures),
                                unsafe_steps: Arc::clone(&local_shared.unsafe_steps),
                                masked_seeds: Arc::clone(&local_shared.masked_seeds),
                                reduced_outputs: Arc::clone(&local_shared.reduced_outputs),
                                taken_over: Arc::clone(&local_shared.taken_over),
                                effect_scope: Arc::clone(&local_shared.effect_scope),
                                kept: iter_kept,
                            };
                            let bo = telemetry::iteration_span(idx).around(Box::pin(execute_scope(
                                &iter_shared,
                                &body_graph_c,
                                &iter_out,
                                &iter_stat,
                                &out_eb_c,
                                &out_si_c,
                                if seed_inputs.is_empty() { None } else { Some(&seed_inputs) },
                                &mut local_ev,
                                Some(&frame),
                                false,
                                loop_depth + 1,
                            )))
                            .await;
                            drop(iter_kept_guard);
                            if let Some(ref ril) = ril_c {
                                ril.lock().expect("ran_in_loop lock").extend(bo.ran);
                            }
                            let record_fail = |sum: ErrorSummary, retry_after_ms: Option<u64>| {
                                if em_c == "fail-fast" {
                                    halted.store(true, Ordering::SeqCst);
                                    let mut guard = first_fatal.lock().unwrap();
                                    if guard.is_none() {
                                        *guard = Some(NodeError {
                                            error_type: "LoopExecutorError",
                                            code: std::borrow::Cow::Borrowed("FAIL_FAST_ABORTED"),
                                            message: format!("{}: {}", sum.error_type, sum.message),
                                            retryable: sum.retryable,
                                            repeat_unsafe: false,
                                            user_message: sum.user_message,
                                            cancelled: false,
                                            error_kind: None,
                                            retry_after_ms,
                                            taken_over: false,
                                            evidence: crate::repeat_safety::ErrorEvidence::default(),
                                        });
                                    }
                                } else {
                                    errors_slots.lock().unwrap().push((idx, sum));
                                }
                            };
                            let istatus = if bo.cancelled {
                                cancelled_flag.store(true, Ordering::SeqCst);
                                "CANCELLED"
                            } else if bo.failed {
                                let sum = bo.first_error_summary.unwrap_or(ErrorSummary {
                                    error_type: "EngineError".into(),
                                    code: Some("ENGINE_VERTEX_FAILED".into()),
                                    message: "iteration failed".into(),
                                    retryable: false,
                                    user_message: None,
                                });
                                record_fail(sum, bo.first_error_retry_after_ms);
                                "FAILED"
                            } else if let Some(hvid) = bo.halt_vertex_id {
                                let hobj = match bo.halt_reason {
                                    Some(r) => serde_json::json!({ "halted": true, "step": hvid, "reason": r }),
                                    None => serde_json::json!({ "halted": true, "step": hvid }),
                                };
                                let hraw = RawJson::from_string(hobj.to_string(), local_opts.max_json_depth)
                                    .unwrap_or_else(|_| RawJson::literal("null"));
                                if let Err(kerr) = kept_items_c.try_add_raw(&end_id_c, &hraw) {
                                    let sum = error_summary_of(&kerr, local_shared.secret_set);
                                    if kerr.repeat_unsafe {
                                        local_shared.effect_scope.note_write_applied();
                                    }
                                    record_fail(sum, None);
                                    "FAILED"
                                } else {
                                    results_slots.lock().unwrap()[idx] = hraw.as_str().to_string();
                                    "BUILT"
                                }
                            } else {
                                let mut br: Option<RawJson> = None;
                                for e in &snap_c.edges {
                                    if e.target == end_id_c && e.target_handle == "bodyResult" {
                                        if let Some(up) = bo.outputs.get(&e.source) {
                                            if let Some(val) = up.get(&e.source_handle) {
                                                if val.as_str() != BRANCH_NOT_TAKEN_SENTINEL {
                                                    br = Some(val.clone());
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                let braw = br.unwrap_or_else(|| RawJson::literal("null"));
                                if let Err(kerr) = kept_items_c.try_add_raw(&end_id_c, &braw) {
                                    let sum = error_summary_of(&kerr, local_shared.secret_set);
                                    if kerr.repeat_unsafe {
                                        local_shared.effect_scope.note_write_applied();
                                    }
                                    record_fail(sum, None);
                                    "FAILED"
                                } else {
                                    results_slots.lock().unwrap()[idx] = braw.as_str().to_string();
                                    "BUILT"
                                }
                            };
                            local_ev.push(RunEvent {
                                event_type: "loop-iteration-finished".to_string(),
                                run_id: snap_c.run_id.clone(),
                                vertex_id: None,
                                ts: (local_opts.clock)(),
                                status: Some(istatus.to_string()),
                                reason: None,
                                reused_from_run_id: None,
                                error: None,
                                loop_vertex_id: Some(loop_id_c.clone()),
                                iteration_index: Some(idx),
                                iteration_total: Some(total),
                                loop_iteration_path: Some(iter_path),
                                attempt: None,
                                max_tries: None,
                                output_summary: None,
                                usage: None,
                                dropped_usage: None,
                                category: "terminal",
                            });
                            if collect {
                                iter_events.lock().unwrap().extend(local_ev.events);
                            }
                        }
                    }));
                }

                let mut join_panic: Option<NodeError> = None;
                while let Some(res) = set.join_next().await {
                    if let Err(join_err) = res {
                        let msg = if join_err.is_panic() {
                            "loop iteration task panicked during execution".to_string()
                        } else {
                            format!("loop iteration task aborted: {join_err}")
                        };
                        halted.store(true, Ordering::SeqCst);
                        if join_panic.is_none() {
                            join_panic = Some(NodeError {
                                error_type: "PanicError",
                                code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED"),
                                message: msg.clone(),
                                retryable: false,
                                repeat_unsafe: true,
                                user_message: Some(msg),
                                cancelled: false,
                                error_kind: None,
                                retry_after_ms: None,
                                taken_over: false,
                                evidence: crate::repeat_safety::ErrorEvidence::default(),
                            });
                        }
                    }
                }

                let evs = iter_events.lock().unwrap().drain(..).collect::<Vec<_>>();
                for ev in evs {
                    events.push_without_callback(ev);
                }
                if let Some(fatal) = first_fatal.lock().unwrap().take().or(join_panic) {
                    return Err(fatal);
                }
                let res_vec = results_slots.lock().unwrap().clone();
                let mut err_vec = errors_slots.lock().unwrap().clone();
                err_vec.sort_by_key(|(i, _)| *i);
                let errors_json: Vec<serde_json::Value> = err_vec
                    .into_iter()
                    .map(|(i, e)| serde_json::json!({ "index": i, "error": e }))
                    .collect();
                let done_json = format!(
                    r#"{{"results":[{}],"errors":{},"cancelled":{}}}"#,
                    res_vec.join(","),
                    serde_json::to_string(&errors_json).unwrap(),
                    cancelled_flag.load(Ordering::SeqCst),
                );
                let done_lease = opts
                    .memory_budget
                    .as_ref()
                    .and_then(|b| b.try_alloc(shared.budget_run_id, done_json.len()).ok());
                map.insert("item".into(), RawJson::literal(BRANCH_NOT_TAKEN_SENTINEL));
                map.insert("done".into(), RawJson::parse_with_lease(done_json, opts.max_json_depth, done_lease).map_err(|e| NodeError::plain(e.to_string()))?);
            }
        }
        "core.loop-end" => {
            let val = gathered
                .raw_or_value("bodyResult", opts.max_json_depth)
                .unwrap_or_else(|| RawJson::literal("null"));
            map.insert("bodyResult".into(), val);
        }
        "core.database-query" => {
            let provider = data.get("provider").and_then(|v| v.as_str()).unwrap_or("postgres");
            let sql_str = data.get("sql").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let op_str = data.get("operation").and_then(|v| v.as_str()).unwrap_or("query").to_string();
            let parameters: Vec<serde_json::Value> = data.get("parameters").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let timeout_ms = data
                .get("timeoutMs")
                .and_then(|v| v.as_f64())
                .map(|f| (f.trunc() as i64).clamp(1_000, 300_000) as u64)
                .unwrap_or(crate::components::postgres::POSTGRES_DEFAULT_QUERY_TIMEOUT_MS);
            let row_cap = crate::components::db_limit::resolve_row_cap();

            let (conn_field, expected_auth, missing_field_msg) = match provider {
                "postgres" => (
                    "postgresConnection",
                    "POSTGRES_USERPASS",
                    "Postgres connection is required when provider='postgres'.",
                ),
                "mysql" => (
                    "mysqlConnection",
                    "MYSQL_USERPASS",
                    "MySQL connection is required when provider='mysql'.",
                ),
                "mssql" => (
                    "mssqlConnection",
                    "MSSQL_USERPASS",
                    "SQL Server connection is required when provider='mssql'.",
                ),
                other => {
                    return Err(NodeError::plain(format!(
                        "Unknown provider: '{other}'. Must be one of: postgres, mysql, mssql."
                    )));
                }
            };

            let conn_id = data
                .get(conn_field)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| NodeError::plain(missing_field_msg))?;

            let creds: HashMap<String, String> = if let Some(ref resolver) = opts.credential_resolver {
                let resolved = resolver
                    .resolve(conn_id, &snapshot.run_id)
                    .await?;
                if resolved.auth_type != expected_auth || resolved.vendor.is_some() {
                    return Err(NodeError::plain(format!(
                        "database-query: expected {expected_auth}, got {}.",
                        resolved.auth_type
                    )));
                }
                let mut m = HashMap::new();
                if let Some(obj) = resolved.creds.as_object() {
                    for (k, v) in obj {
                        match v {
                            serde_json::Value::String(s) => {
                                m.insert(k.clone(), s.clone());
                            }
                            serde_json::Value::Number(n) => {
                                m.insert(k.clone(), n.to_string());
                            }
                            serde_json::Value::Bool(b) => {
                                m.insert(k.clone(), b.to_string());
                            }
                            _ => {}
                        }
                    }
                }
                m
            } else {
                snapshot
                    .creds
                    .get(conn_id)
                    .cloned()
                    .ok_or_else(|| NodeError::plain(format!("database-query: missing credentials for '{conn_id}'")))?
            };
            let raw_password = creds.get("password").cloned().unwrap_or_default();

            if let Some(ref wg) = opts.write_guard {
                let sql_safety = repeat_safety_of_sql(&sql_str);
                if sql_safety != RepeatSafety::ReadOnly {
                    wg.before_write(&node.id, sql_safety == RepeatSafety::Idempotent)
                        .await
                        .map_err(|e| match e {
                            crate::runtime_services::WriteGuardError::TakenOver => NodeError::taken_over(),
                            crate::runtime_services::WriteGuardError::Cancelled => NodeError::cancelled(),
                            crate::runtime_services::WriteGuardError::Other(m) => NodeError::plain(m),
                        })?;
                }
            }

            let res = match provider {
                "postgres" => {
                    let params = PostgresQueryParams {
                        host: creds.get("host").cloned().unwrap_or_default(),
                        port: creds.get("port").and_then(|s| s.parse().ok()).unwrap_or(5432),
                        database: creds.get("database").cloned().unwrap_or_default(),
                        user: creds.get("username").or_else(|| creds.get("user")).cloned().unwrap_or_default(),
                        password: raw_password.clone(),
                        sql: sql_str,
                        operation: op_str,
                        allow_private_ips: opts.allow_private_ips,
                        ssl: matches!(creds.get("ssl").map(String::as_str), Some("require" | "true")),
                        extra_ca_cert_der: opts.extra_ca_cert_der.clone(),
                        row_cap,
                        max_bytes: crate::components::postgres::POSTGRES_MAX_BYTES,
                        parameters,
                        timeout_ms,
                        connect_timeout_ms: None,
                        cancel_rx: Some(cancel_rx),
                        memory_budget: opts.memory_budget.as_ref().map(|b| (Arc::clone(b), shared.budget_run_id)),
                    };
                    run_postgres_query(&params, witness).await.map_err(|e| {
                        if e.cancelled {
                            NodeError::cancelled()
                        } else {
                            NodeError {
                                error_type: "EngineError",
                                code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED"),
                                message: crate::components::db_limit::scrub_password(&e.message, &raw_password),
                                retryable: false,
                                repeat_unsafe: !shared
                                    .effect_scope
                                    .may_repeat_after(&e.evidence, crate::repeat_safety::RepeatWhen::Later),
                                user_message: None,
                                cancelled: false,
                                error_kind: None,
                                retry_after_ms: None,
                                taken_over: false,
                                evidence: e.evidence,
                            }
                        }
                    })?
                }
                "mysql" => {
                    let params = crate::components::mysql::MysqlQueryParams {
                        host: creds.get("host").cloned().unwrap_or_default(),
                        port: creds.get("port").and_then(|s| s.parse().ok()).unwrap_or(3306),
                        database: creds.get("database").cloned().unwrap_or_default(),
                        user: creds.get("username").or_else(|| creds.get("user")).cloned().unwrap_or_default(),
                        password: raw_password.clone(),
                        sql: sql_str,
                        operation: op_str,
                        allow_private_ips: opts.allow_private_ips,
                        ssl: matches!(creds.get("ssl").map(String::as_str), Some("require" | "true")),
                        extra_ca_cert_der: opts.extra_ca_cert_der.clone(),
                        row_cap,
                        parameters,
                        timeout_ms,
                        cancel_rx: Some(cancel_rx),
                    };
                    crate::components::mysql::run_mysql_query(&params, witness).await.map_err(|e| {
                        if e.cancelled {
                            NodeError::cancelled()
                        } else {
                            NodeError {
                                error_type: "EngineError",
                                code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED"),
                                message: crate::components::db_limit::scrub_password(&e.message, &raw_password),
                                retryable: false,
                                repeat_unsafe: !shared
                                    .effect_scope
                                    .may_repeat_after(&e.evidence, crate::repeat_safety::RepeatWhen::Later),
                                user_message: None,
                                cancelled: false,
                                error_kind: None,
                                retry_after_ms: None,
                                taken_over: false,
                                evidence: e.evidence,
                            }
                        }
                    })?
                }
                _ => {
                    let encrypt = !matches!(creds.get("encrypt").map(String::as_str), Some("false"));
                    let params = crate::components::mssql::MssqlQueryParams {
                        server: creds.get("server").or_else(|| creds.get("host")).cloned().unwrap_or_default(),
                        port: creds.get("port").and_then(|s| s.parse().ok()).unwrap_or(1433),
                        database: creds.get("database").cloned().unwrap_or_default(),
                        user: creds.get("username").or_else(|| creds.get("user")).cloned().unwrap_or_default(),
                        password: raw_password.clone(),
                        sql: sql_str,
                        operation: op_str,
                        allow_private_ips: opts.allow_private_ips,
                        encrypt,
                        extra_ca_cert_der: opts.extra_ca_cert_der.clone(),
                        row_cap,
                        parameters,
                        timeout_ms,
                        cancel_rx: Some(cancel_rx),
                    };
                    crate::components::mssql::run_mssql_query(&params, witness).await.map_err(|e| {
                        if e.cancelled {
                            NodeError::cancelled()
                        } else {
                            NodeError {
                                error_type: "EngineError",
                                code: std::borrow::Cow::Borrowed("ENGINE_VERTEX_FAILED"),
                                message: crate::components::db_limit::scrub_password(&e.message, &raw_password),
                                retryable: false,
                                repeat_unsafe: !shared
                                    .effect_scope
                                    .may_repeat_after(&e.evidence, crate::repeat_safety::RepeatWhen::Later),
                                user_message: None,
                                cancelled: false,
                                error_kind: None,
                                retry_after_ms: None,
                                taken_over: false,
                                evidence: e.evidence,
                            }
                        }
                    })?
                }
            };
            map.insert("result".into(), res);
        }
        other => {
            if let Some(desc) = opts.connector_descs.get(other) {
                let conn_id = data.get("connectorInstanceId").and_then(|v| v.as_str()).unwrap_or("");
                let creds = snapshot.creds.get(conn_id).cloned().unwrap_or_default();
                let inputs = RawJson::from_string(data.to_string(), opts.max_json_depth).map_err(|e| NodeError::plain(e.to_string()))?;
                let offline = prepared_replies
                    .get(&node.id)
                    .map(|arc| RawJson::parse(Arc::clone(arc), opts.max_json_depth))
                    .transpose()
                    .map_err(|e| NodeError::plain(e.to_string()))?;
                let resolved_org = snapshot
                    .organization_id
                    .clone()
                    .or_else(|| opts.org_id.clone())
                    .filter(|s| !s.trim().is_empty());
                let mut h_opts = HttpGuardOptions {
                    allow_insecure_http: opts.allow_insecure_http,
                    allow_private_ips: opts.allow_private_ips,
                    max_response_bytes: opts.max_response_bytes,
                    body_stall_timeout: opts.body_stall_timeout,
                    extra_ca_cert_der: opts.extra_ca_cert_der.clone(),
                    cancel_rx: Some(cancel_rx),
                    memory_budget: opts.memory_budget.as_ref().map(|b| (Arc::clone(b), shared.budget_run_id)),
                    org_id: resolved_org,
                    ..Default::default()
                };
                h_opts.allowed_hosts = Some(desc.allowed_hosts.clone());
                let out = run_declarative_connector(desc, &inputs, &creds, offline, witness, &h_opts)
                    .await
                    .map_err(NodeError::plain)?;
                for (k, v) in out.iter_object().map_err(|e| NodeError::plain(e.to_string()))?.flatten_entries()? {
                    map.insert(k, v);
                }
            } else {
                return Err(NodeError::plain(format!("unknown component type: {other}")));
            }
        }
    }
    if let Some(line) = log_line_of_step(&node.component_id, data, &map) {
        shared.r2c_state.emit_log(&node.id, "info", line, None);
    }
    Ok(map)
}

/// What a step says about its result in the log, where that can be told from its inputs and outputs.
fn log_line_of_step(component_id: &str, inputs: &serde_json::Value, outputs: &BTreeMap<String, RawJson>) -> Option<String> {
    let input = |name: &str, default: &str| inputs.get(name).and_then(|value| value.as_str()).unwrap_or(default).to_string();
    let count = |name: &str| outputs.get(name).map_or("undefined", |count| count.as_str());
    match component_id {
        "core.halt" => Some(input("reason", "")).filter(|reason| !reason.is_empty()).map(|reason| format!("Run halted: {reason}")),
        "core.error-handler" => {
            let error = outputs.get("error")?.to_value();
            let text = |name: &str| error.get(name).and_then(|value| value.as_str()).unwrap_or("").to_string();
            Some(format!("Error caught from {} at {}: {}", text("componentId"), text("vertexId"), text("message")))
        }
        "core.database-query" => {
            Some(format!("DatabaseQuery ({}) {} — rowCount={}", input("provider", "postgres"), input("operation", "query"), count("rowCount")))
        }
        crate::components::r2a_steps::VECTOR_SEARCH_ID => {
            let (provider, namespace, count) = (input("provider", ""), input("namespace", "default"), count("count"));
            let table = if provider == "pgvector" { format!("\"{}\" ", input("tableName", "kineticflux_vectors")) } else { String::new() };
            Some(if input("operation", "") == "query" {
                format!("VectorSearch {provider} query returned {count} match(es) from {table}namespace=\"{namespace}\"")
            } else {
                format!("VectorSearch {provider} upsert inserted/updated {count} document(s) in {table}namespace=\"{namespace}\"")
            })
        }
        _ => None,
    }
}

trait ObjectIterExt {
    fn flatten_entries(self) -> Result<Vec<(String, RawJson)>, NodeError>;
}

impl ObjectIterExt for crate::raw_json::ObjectIter {
    fn flatten_entries(mut self) -> Result<Vec<(String, RawJson)>, NodeError> {
        let mut out = Vec::new();
        while let Some(e) = self.next_entry().map_err(|e| NodeError::plain(e.to_string()))? {
            out.push(e);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod r1d_unit_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn coerce_wired_input_value_matches_executor_ts() {
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!(42), "STRING"),
            json!("42")
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!(true), "MULTILINE_STRING"),
            json!("true")
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!({"a": 1}), "STRING"),
            json!("{\"a\":1}")
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!("42"), "INTEGER"),
            json!(42)
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!("0x10"), "INTEGER"),
            json!(16)
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!(""), "INTEGER"),
            json!("")
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!("12abc"), "INTEGER"),
            json!("12abc")
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!("3.5"), "INTEGER"),
            json!("3.5")
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!("true"), "BOOLEAN"),
            json!(true)
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!("1"), "BOOLEAN"),
            json!(true)
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!("YES"), "BOOLEAN"),
            json!(true)
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!("false"), "BOOLEAN"),
            json!(false)
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!("0"), "BOOLEAN"),
            json!(false)
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!("no"), "BOOLEAN"),
            json!(false)
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!({"x": 1}), "DATA"),
            json!({"x": 1})
        );
        assert_eq!(
            crate::value_rules::coerce_wired_value(json!(null), "STRING"),
            json!(null)
        );
    }

    #[test]
    fn db_query_repeat_safety_uses_gathered_sql() {
        let node = SnapshotNode {
            id: "db1".to_string(),
            component_id: "core.database-query".to_string(),
            component_version: json!(1),
            data: json!({ "sql": "SELECT 1" }),
        };
        let edge = SnapshotEdge {
            source: "src".to_string(),
            source_handle: "sql".to_string(),
            target: "db1".to_string(),
            target_handle: "sql".to_string(),
            kind: None,
        };
        let mut status = HashMap::new();
        status.insert("src".to_string(), VertexStatus::Built);
        let empty_inputs = HashMap::new();

        // Wired INSERT overrides literal SELECT 1 -> Unsafe.
        let mut outputs_write = BTreeMap::new();
        let mut src_w = BTreeMap::new();
        src_w.insert(
            "sql".to_string(),
            RawJson::from_string(r#""INSERT INTO t VALUES (1)""#.to_string(), 16).unwrap(),
        );
        outputs_write.insert("src".to_string(), src_w);
        let g_write = gather_inputs_for_vertex(
            &node,
            &[&edge],
            &outputs_write,
            &status,
            &empty_inputs,
            None,
            &GatherScope { nodes: &[], log: None, now: "2026-12-31T00:00:00.000Z" },
        )
        .unwrap();
        assert_eq!(node_repeat_safety(&node, &g_write.inputs), RepeatSafety::Unsafe);

        // Templated SQL resolving to SELECT 1 -> ReadOnly.
        let mut tpl_node = node.clone();
        tpl_node.data = json!({ "sql": "{{src.sql}}" });
        let trig_edge = SnapshotEdge {
            source: "src".to_string(),
            source_handle: "sql".to_string(),
            target: "db1".to_string(),
            target_handle: "trigger".to_string(),
            kind: None,
        };
        let mut outputs_read = BTreeMap::new();
        let mut src_r = BTreeMap::new();
        src_r.insert(
            "sql".to_string(),
            RawJson::from_string(r#""SELECT 1""#.to_string(), 16).unwrap(),
        );
        outputs_read.insert("src".to_string(), src_r);
        let g_read = gather_inputs_for_vertex(
            &tpl_node,
            &[&trig_edge],
            &outputs_read,
            &status,
            &empty_inputs,
            None,
            &GatherScope { nodes: &[], log: None, now: "2026-12-31T00:00:00.000Z" },
        )
        .unwrap();
        assert_eq!(node_repeat_safety(&tpl_node, &g_read.inputs), RepeatSafety::ReadOnly);
    }
}
