use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kf_engine::engine::{execute_run, EngineOptions, RunEvent, RunResult, VertexFailure};
use kf_engine::runtime_services::{
    ArtifactStore, ConversationStore, CredentialError, CredentialResolver, RateLimitChecker,
    ResolvedConnectorCreds, TierModelResolver, VertexPayloadRecord, VertexPayloadSink,
    WriteGuard, WriteGuardError,
};
use serde_json::{json, Value};
use tokio::sync::watch;

use crate::config::WorkerConfig;
use crate::fallback::{persist_artifact_fallback, HttpRunTerminalNotifier};
use crate::lifecycle::{
    begin_writing, cut_off_error, write_terminal_with_retry, HeartbeatGuard, PerRunHeartbeat,
    RunningAttempts, WorkerEnd, MAX_HEARTBEAT_SILENCE_MS, MAX_TIMES_GIVEN_BACK,
    TERMINAL_WRITE_RETRY_DELAYS_MS,
};
use crate::logging::WorkerLogger;
use crate::metrics::WorkerMetrics;
use crate::redis_runtime::{
    wake_workers, CancelSubscriber, KeptTime, RedisHandle, RedisRunEventEmitter, RunFinishedGate,
};
use crate::retry::{build_retry_seed_outputs, compute_backoff_seconds, should_auto_retry};
use crate::run_source::{ClaimedRun, RunSource, TerminalErrorBody, TerminalOutcome};
use crate::snapshot::{
    default_manifest_secret_inputs, load_snapshot_for_run_with_manifests, SnapshotPrepOutcome,
};
use crate::svc_client::{
    within_audit_limit, ArtifactRecordEntry, ConnectorInstanceResolver, SvcInternalClient,
    TerminalEventBody, VertexPayloadDto,
};

/// Keeps the credentials that a run uses out of its log and its result.
pub(crate) struct HidingCredentialResolver {
    pub inner: Arc<dyn CredentialResolver>,
    pub run_log: WorkerLogger,
}

fn register_cred_secrets(run_log: &WorkerLogger, val: &Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "host" | "port" | "region" | "authType" | "vendor" | "headerName" | "secure"
                ) {
                    continue;
                }
                register_cred_secrets(run_log, v);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                register_cred_secrets(run_log, item);
            }
        }
        Value::String(s) if s.len() >= 4 => {
            run_log.register_secret(s);
        }
        _ => {}
    }
}

#[async_trait]
impl CredentialResolver for HidingCredentialResolver {
    async fn resolve(
        &self,
        connector_instance_id: &str,
        flow_run_id: &str,
    ) -> Result<ResolvedConnectorCreds, CredentialError> {
        let resolved = self.inner.resolve(connector_instance_id, flow_run_id).await?;
        register_cred_secrets(&self.run_log, &resolved.creds);
        Ok(resolved)
    }
}

/// Aborts a spawned task if its owning future is cancelled/dropped (R1c.10).
pub(crate) struct AbortOnDrop<T>(pub(crate) Option<tokio::task::JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    async fn wait(mut self) -> Result<T, tokio::task::JoinError> {
        let h = self.0.as_mut().expect("handle present");
        let res = h.await;
        self.0 = None;
        res
    }

    async fn wait_mut(&mut self) -> Result<T, tokio::task::JoinError> {
        let h = self.0.as_mut().expect("handle present");
        let res = h.await;
        self.0 = None;
        res
    }
}

async fn wait_for_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

struct RunningAttemptGuard {
    running_attempts: RunningAttempts,
    flow_run_id: String,
    enqueue_nonce: String,
}

impl Drop for RunningAttemptGuard {
    fn drop(&mut self) {
        self.running_attempts
            .remove_attempt(&self.flow_run_id, &self.enqueue_nonce);
    }
}

const LOAD_AGAIN_MS: u64 = 1000;
const MAX_LOAD_FAILURES: u32 = 3;

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

struct WorkerVertexPayloadSink {
    svc: SvcInternalClient,
    flow_run_id: String,
    run_log: WorkerLogger,
    pending: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl WorkerVertexPayloadSink {
    fn new(svc: SvcInternalClient, flow_run_id: String, run_log: WorkerLogger) -> Self {
        Self {
            svc,
            flow_run_id,
            run_log,
            pending: Arc::new(Mutex::new(Vec::new())),
        }
    }

    async fn drain(&self, timeout_ms: Option<u64>) {
        let handles: Vec<_> = {
            let mut g = self.pending.lock().expect("payload handles lock");
            std::mem::take(&mut *g)
        };
        if handles.is_empty() {
            return;
        }
        let join_all = async move {
            for h in handles {
                let _ = h.await;
            }
        };
        if let Some(ms) = timeout_ms {
            let _ = tokio::time::timeout(Duration::from_millis(ms), join_all).await;
        } else {
            join_all.await;
        }
    }
}

fn normalize_audit_map(v: Value) -> serde_json::Map<String, Value> {
    match v {
        Value::Object(m) => m,
        other => {
            let mut m = serde_json::Map::new();
            m.insert("value".to_string(), other);
            m
        }
    }
}

#[async_trait]
impl VertexPayloadSink for WorkerVertexPayloadSink {
    async fn post_payload(&self, dto: VertexPayloadRecord) {
        let already = dto.already_redacted;
        let safe_input = dto.input_payload.map(|v| {
            let redacted = if already {
                v
            } else {
                self.run_log.redact_audit_value(v)
            };
            normalize_audit_map(redacted)
        });
        let safe_output = dto.output_payload.map(|v| {
            let redacted = if already {
                v
            } else {
                self.run_log.redact_audit_value(v)
            };
            normalize_audit_map(redacted)
        });
        let wire = within_audit_limit(VertexPayloadDto {
            vertex_id: dto.vertex_id,
            iteration_index: dto.iteration_index.map(|i| i as u64),
            loop_iteration_path: dto.loop_iteration_path,
            input_payload: safe_input,
            output_payload: safe_output,
        });
        let svc = self.svc.clone();
        let rid = self.flow_run_id.clone();
        let handle = tokio::spawn(kf_engine::telemetry::here().around(async move {
            svc.post_vertex_payload(&rid, &wire).await;
        }));
        self.pending.lock().expect("payload handles lock").push(handle);
    }
}

#[derive(Default)]
struct WriteRecordState {
    recorded_unsafe: bool,
    recorded_harmless: bool,
}

struct RunWriteGuard {
    run_source: Arc<dyn RunSource>,
    flow_run_id: String,
    enqueue_nonce: String,
    heartbeat: PerRunHeartbeat,
    cancel_rx: watch::Receiver<bool>,
    /// Serializes `begin_writing` across concurrent branches so NO second write leaves
    /// before the database has confirmed the first write marker (R1c.6).
    record_state: tokio::sync::Mutex<WriteRecordState>,
    taken_over: AtomicBool,
    did_harmless_write: AtomicBool,
}

#[async_trait]
impl WriteGuard for RunWriteGuard {
    async fn before_write(&self, _vertex_id: &str, harmless: bool) -> Result<(), WriteGuardError> {
        let mut crx = self.cancel_rx.clone();
        if let Err(_) = self.heartbeat.confirm(&mut crx).await {
            if self.heartbeat.is_lost() {
                self.taken_over.store(true, Ordering::SeqCst);
                return Err(WriteGuardError::TakenOver);
            }
            return Err(WriteGuardError::Cancelled);
        }
        let mut st = self.record_state.lock().await;
        if harmless {
            if !st.recorded_unsafe && !st.recorded_harmless {
                if let Err(_) = begin_writing(
                    Arc::clone(&self.run_source),
                    &self.flow_run_id,
                    &self.enqueue_nonce,
                    true,
                    &mut crx,
                )
                .await
                {
                    if !*crx.borrow() {
                        self.taken_over.store(true, Ordering::SeqCst);
                        return Err(WriteGuardError::TakenOver);
                    }
                    return Err(WriteGuardError::Cancelled);
                }
                st.recorded_harmless = true;
                self.did_harmless_write.store(true, Ordering::SeqCst);
            }
        } else if !st.recorded_unsafe {
            match begin_writing(
                Arc::clone(&self.run_source),
                &self.flow_run_id,
                &self.enqueue_nonce,
                false,
                &mut crx,
            )
            .await
            {
                Ok(()) => {
                    st.recorded_unsafe = true;
                }
                Err(_) => {
                    if !*crx.borrow() {
                        self.taken_over.store(true, Ordering::SeqCst);
                        return Err(WriteGuardError::TakenOver);
                    }
                    return Err(WriteGuardError::Cancelled);
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct HandlerDeps {
    pub config: WorkerConfig,
    pub worker_id: String,
    pub log: WorkerLogger,
    pub metrics: WorkerMetrics,
    pub run_source: Arc<dyn RunSource>,
    pub svc_client: Option<SvcInternalClient>,
    pub connector_resolver: Option<ConnectorInstanceResolver>,
    pub terminal_notifier: Option<HttpRunTerminalNotifier>,
    pub event_emitter: Option<RedisRunEventEmitter>,
    pub cancel_subscriber: CancelSubscriber,
    pub running_attempts: RunningAttempts,
    /// Fires ONLY when worker shutdown enters its reserve phase (NOT immediately on SIGTERM).
    pub cut_off_rx: watch::Receiver<Option<WorkerEnd>>,
    pub artifact_store: Option<Arc<dyn ArtifactStore>>,
    pub tier_model_resolver: Option<Arc<dyn TierModelResolver>>,
    pub circuit_breaker: Option<Arc<dyn kf_engine::models::CircuitBreaker>>,
    pub conversation_store: Option<Arc<dyn ConversationStore>>,
    pub rate_limiter: Option<Arc<dyn RateLimitChecker>>,
    pub manifest_secret_inputs: Option<HashMap<String, Vec<String>>>,
    pub heartbeat_max_silence_ms: Option<u64>,
    pub wake_redis: Option<RedisHandle>,
}

fn longest_vendor_retry_after_ms(failures: &[&VertexFailure]) -> Option<f64> {
    let mut longest: Option<u64> = None;
    for f in failures {
        if let Some(ms) = f.retry_after_ms {
            if ms > 0 {
                longest = Some(longest.map_or(ms, |cur| cur.max(ms)));
            }
        }
    }
    longest.map(|m| m as f64)
}

const FLOW_OUTPUTS_KIND: &str = "FLOW_OUTPUTS";

/// Exact port of `runner/src/shared/finalRunResult.ts::buildFinalRunResult`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_final_run_result(
    out_map: serde_json::Map<String, Value>,
    halt_vertex_id: Option<&str>,
    succeeded: bool,
    failures: &[VertexFailure],
    reduced_outputs: &[String],
    masked_seeds: &HashSet<String>,
    unsafe_steps: &HashSet<String>,
    run_log: &WorkerLogger,
) -> Value {
    let halt_envelope = if succeeded {
        halt_vertex_id.and_then(|hid| {
            out_map.get(hid).and_then(|v| {
                let obj = v.as_object()?;
                (obj.get("kind").and_then(Value::as_str) == Some(FLOW_OUTPUTS_KIND))
                    .then(|| obj.clone())
            })
        })
    } else {
        None
    };

    let Some(mut envelope) = halt_envelope else {
        let mut res = serde_json::Map::new();
        res.insert("outputs".to_string(), Value::Object(out_map.clone()));
        let masked_outputs: Vec<Value> = reduced_outputs
            .iter()
            .filter(|vid| out_map.contains_key(vid.as_str()))
            .map(|vid| {
                let may_repeat = !masked_seeds.contains(vid) && !unsafe_steps.contains(vid);
                json!({ "vertexId": vid, "mayRepeat": may_repeat })
            })
            .collect();
        if !masked_outputs.is_empty() {
            res.insert("maskedOutputs".to_string(), Value::Array(masked_outputs));
        }
        return Value::Object(res);
    };

    let handled: Vec<Value> = failures
        .iter()
        .filter(|f| f.handled)
        .map(|f| {
            let msg = run_log.redact_text(&f.message);
            let umsg = f.user_message.as_deref().map(|u| run_log.redact_text(u));
            serde_json::to_value(TerminalErrorBody::from_vertex_failure(
                f.error_type.clone(),
                f.code.clone(),
                msg.chars().take(2000).collect::<String>(),
                f.retryable,
                umsg,
                f.vertex_id.clone(),
                f.component_type.clone(),
            ))
            .unwrap_or(Value::Null)
        })
        .collect();
    if !handled.is_empty() {
        envelope.insert("handledFailures".to_string(), Value::Array(handled));
    }
    Value::Object(envelope)
}

fn substitute_artifact_placeholders(val: &mut Value, subs: &HashMap<String, String>) {
    match val {
        Value::String(s) => {
            if let Some(real_id) = subs.get(s) {
                *s = real_id.clone();
            }
        }
        Value::Array(arr) => {
            for item in arr {
                substitute_artifact_placeholders(item, subs);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                substitute_artifact_placeholders(v, subs);
            }
        }
        _ => {}
    }
}

struct RunCleanupGuard<'a> {
    deps: &'a HandlerDeps,
    flow_run_id: String,
    enqueue_nonce: String,
}

impl Drop for RunCleanupGuard<'_> {
    fn drop(&mut self) {
        self.deps
            .cancel_subscriber
            .unregister_attempt(&self.flow_run_id, &self.enqueue_nonce);
        self.deps
            .running_attempts
            .remove_attempt(&self.flow_run_id, &self.enqueue_nonce);
        // Only evict cached connector credentials once no other attempt for this run is active.
        if !self.deps.running_attempts.has_run(&self.flow_run_id) {
            if let Some(ref resolver) = self.deps.connector_resolver {
                resolver.evict_run(&self.flow_run_id);
            }
        }
    }
}

struct ActiveRunMetricsGuard<'a>(&'a WorkerMetrics, String);

impl Drop for ActiveRunMetricsGuard<'_> {
    fn drop(&mut self) {
        self.0.dec_active_runs(&self.1);
    }
}

/// Waits for the end of a run. At its deadline, or as soon as `abort_tx` says stop, it gets `grace` to end by itself.
/// Without a result it did not, and has been cut off. Also says whether the deadline has passed.
pub(crate) async fn run_until_stopped(
    mut run: AbortOnDrop<RunResult>,
    timeout: Duration,
    grace: Duration,
    abort_tx: &watch::Sender<bool>,
) -> (Option<Result<RunResult, tokio::task::JoinError>>, bool) {
    let mut abort_rx = abort_tx.subscribe();
    let timed_out = tokio::select! {
        ended = run.wait_mut() => return (Some(ended), false),
        _ = tokio::time::sleep(timeout) => {
            let _ = abort_tx.send(true);
            true
        }
        _ = wait_for_true(&mut abort_rx) => false,
    };
    // Steps that are still at work after it may have written.
    let ended = if grace.is_zero() { None } else { tokio::time::timeout(grace, run.wait_mut()).await.ok() };
    (ended, timed_out)
}

/// What is known of a run that had to be cut off. Each step that was at work may have written.
pub(crate) fn cut_off_result(
    status: &str,
    error: String,
    in_flight: HashSet<String>,
    effects: &kf_engine::repeat_safety::EffectScope,
    live_outputs: &Mutex<BTreeMap<String, BTreeMap<String, kf_engine::raw_json::RawJson>>>,
) -> RunResult {
    let mut unsafe_steps = effects.unsafe_steps();
    unsafe_steps.extend(in_flight);
    let mut changing_steps = effects.changing_steps();
    changing_steps.extend(unsafe_steps.iter().cloned());
    RunResult {
        status: status.to_string(),
        events: Vec::new(),
        event_count: 0,
        outputs: live_outputs.lock().expect("live_outputs lock").clone(),
        hashes: Default::default(),
        effects: Vec::new(),
        recorded_artifacts: Vec::new(),
        billing_usage: Vec::new(),
        content_blocks: Vec::new(),
        step_logs: Vec::new(),
        error: Some(error),
        failures: Vec::new(),
        unsafe_steps,
        changing_steps,
        masked_seeds: HashSet::new(),
        reduced_outputs: Vec::new(),
        halt_vertex_id: None,
        taken_over: false,
        is_event_declined: false,
    }
}

/// Keeps the list of the steps that are at work.
pub(crate) fn note_in_flight(event: &RunEvent, in_flight: &mut HashSet<String>) {
    let Some(vertex_id) = &event.vertex_id else { return };
    match event.event_type.as_str() {
        "vertex-started" => {
            in_flight.insert(vertex_id.clone());
        }
        "vertex-built" | "vertex-failed" | "vertex-failed-handled" | "vertex-cancelled" | "vertex-skipped" => {
            in_flight.remove(vertex_id);
        }
        _ => {}
    }
}

/// The outputs of a run as they are stored: without secrets, and with the ids that svc gave the artifacts.
pub(crate) fn outputs_for_svc(
    outputs: &BTreeMap<String, BTreeMap<String, kf_engine::raw_json::RawJson>>,
    artifact_ids: &HashMap<String, String>,
    run_log: &WorkerLogger,
) -> serde_json::Map<String, Value> {
    let stored = |raw: &kf_engine::raw_json::RawJson| {
        let redacted = run_log.redact_text(raw.as_str());
        let mut value = kf_engine::raw_json::parse_json_value_bounded(&redacted, kf_engine::raw_json::DEFAULT_MAX_DEPTH)
            .unwrap_or(Value::String(redacted));
        if !artifact_ids.is_empty() {
            substitute_artifact_placeholders(&mut value, artifact_ids);
        }
        value
    };
    let of_step = |handles: &BTreeMap<String, kf_engine::raw_json::RawJson>| handles.iter().map(|(name, raw)| (name.clone(), stored(raw))).collect();
    outputs.iter().map(|(vertex_id, handles)| (vertex_id.clone(), Value::Object(of_step(handles)))).collect()
}

/// Process-wide worker memory budget derived from `KF_MEMORY_BUDGET_MB` or Linux cgroup limit.
pub(crate) fn default_worker_memory_budget() -> Arc<kf_engine::memory_budget::MemoryBudget> {
    static BUDGET: std::sync::OnceLock<Arc<kf_engine::memory_budget::MemoryBudget>> =
        std::sync::OnceLock::new();
    Arc::clone(BUDGET.get_or_init(|| kf_engine::memory_budget::MemoryBudget::from_cgroup_or_mb(None)))
}

/// Executes one claimed run end-to-end (R1.3 + R1.4 + R1b).
pub async fn handle_claimed_run(deps: &HandlerDeps, claimed: ClaimedRun) -> String {
    let started = Instant::now();
    deps.metrics.inc_active_runs(&claimed.organization_id);
    let _active_metrics_guard = ActiveRunMetricsGuard(&deps.metrics, claimed.organization_id.clone());
    let flow_run_id = claimed.flow_run_id.clone();
    let enqueue_nonce = claimed.enqueue_nonce.clone();

    // Register immediately after claim and start heartbeat BEFORE `load_run` so the reaper
    // cannot reclaim the run while a transient DB/network outage retries loading (Job 31.3).
    if deps
        .running_attempts
        .insert(flow_run_id.clone(), enqueue_nonce.clone())
    {
        let _ = deps
            .run_source
            .record_stop(&[(flow_run_id.clone(), enqueue_nonce.clone())])
            .await;
    }
    let _running_attempt_guard = RunningAttemptGuard {
        running_attempts: deps.running_attempts.clone(),
        flow_run_id: flow_run_id.clone(),
        enqueue_nonce: enqueue_nonce.clone(),
    };

    // Point 7: run-scoped redactor — NEVER mutates the process-wide `deps.log` secret list.
    let run_log = deps.log.for_run();
    let (abort_tx, abort_rx) = watch::channel(false);
    let mut cut_off_rx = deps.cut_off_rx.clone();

    // Point 4: HeartbeatGuard aborts the heartbeat task automatically on Drop (even on panic!).
    let abort_tx_hb = abort_tx.clone();
    let max_silence = Duration::from_millis(
        deps.heartbeat_max_silence_ms
            .unwrap_or(MAX_HEARTBEAT_SILENCE_MS),
    );
    let heartbeat = PerRunHeartbeat::start_with_max_silence(
        Arc::clone(&deps.run_source),
        flow_run_id.clone(),
        enqueue_nonce.clone(),
        Duration::from_secs(deps.config.heartbeat_interval_s.max(1)),
        max_silence,
        Arc::new(move || {
            let _ = abort_tx_hb.send(true);
        }),
        run_log.clone(),
    );
    let heartbeat_guard = HeartbeatGuard(heartbeat.clone());

    let mut abort_rx_load = abort_rx.clone();
    let mut load_failures = 0u32;
    let run = loop {
        if cut_off_rx.borrow().is_some() || heartbeat.is_lost() {
            if !heartbeat.is_lost() {
                if let Ok(true) = deps
                    .run_source
                    .give_back_run(&flow_run_id, &enqueue_nonce, false)
                    .await
                {
                    run_log.info(
                        "run_given_back_during_load_on_cutoff",
                        json!({ "flowRunId": flow_run_id }),
                    );
                }
                drop(heartbeat_guard);
                return "GIVEN_BACK".to_string();
            }
            drop(heartbeat_guard);
            deps.metrics.inc_job_dropped("heartbeat_lost");
            return "LOST".to_string();
        }
        match deps.run_source.load_run(&flow_run_id, &enqueue_nonce).await {
            Ok(Some(r)) => break r,
            Ok(None) => {
                deps.metrics.inc_job_dropped("replay_nonce_mismatch");
                run_log.warn(
                    "run_dropped_missing_or_nonce_mismatch",
                    json!({ "flowRunId": flow_run_id }),
                );
                drop(heartbeat_guard);
                return "DROPPED".to_string();
            }
            Err(err) => {
                load_failures += 1;
                if !err.is_transient_away() && load_failures >= MAX_LOAD_FAILURES {
                    run_log.error(
                        "load_run_failed",
                        json!({ "flowRunId": flow_run_id, "failures": load_failures, "err": err.to_string() }),
                    );
                    let ended_at = Instant::now();
                    let finished_at =
                        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                    let base_outcome = TerminalOutcome {
                        flow_run_id: flow_run_id.clone(),
                        enqueue_nonce: enqueue_nonce.clone(),
                        status: "FAILED".to_string(),
                        finished_at,
                        result: None,
                        error: Some(TerminalErrorBody::simple(
                            "LoadError",
                            run_log
                                .redact_text(&err.to_string())
                                .chars()
                                .take(2000)
                                .collect::<String>(),
                        )),
                        kept_compute_ms: 0,
                        ended_ms_ago: 0,
                    };
                    let _ = write_terminal_with_retry(
                        || {
                            let mut o = base_outcome.clone();
                            o.ended_ms_ago = ended_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
                            deps.run_source.finish_run(o)
                        },
                        &run_log,
                        &flow_run_id,
                        TERMINAL_WRITE_RETRY_DELAYS_MS,
                    )
                    .await;
                    drop(heartbeat_guard);
                    deps.metrics.inc_job_processed("FAILED");
                    return "FAILED".to_string();
                }
                run_log.warn(
                    "load_run_retrying",
                    json!({ "flowRunId": flow_run_id, "failures": load_failures, "err": err.to_string() }),
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(LOAD_AGAIN_MS)) => {}
                    _ = cut_off_rx.changed() => {}
                    _ = wait_for_true(&mut abort_rx_load) => {}
                }
            }
        }
    };

    // Defense-in-depth: on-prem runs should never reach the cloud worker.
    if run.execution_target_agent_id.is_some() {
        drop(heartbeat_guard);
        deps.metrics.inc_job_dropped("misrouted_on_prem");
        return "DROPPED".to_string();
    }

    // S2: if cancellation was requested before start, finish as CANCELLED without executing steps.
    if run.cancel_requested_at.is_some() {
        let gate_arc = Arc::new(Mutex::new(RunFinishedGate::new(&flow_run_id)));
        run_log.info(
            "run_cancel_requested_before_start",
            json!({ "flowRunId": flow_run_id }),
        );
        let s = finalize_terminal(
            deps,
            &run,
            &enqueue_nonce,
            "CANCELLED",
            None,
            None,
            0,
            &gate_arc,
            &run_log,
        )
        .await;
        drop(heartbeat_guard);
        deps.metrics.record_run_duration(
            &s,
            &run.organization_id,
            started.elapsed().as_secs_f64(),
        );
        deps.metrics.inc_job_processed(&s);
        return s;
    }

    let gate = RunFinishedGate::new(&flow_run_id);
    let kept_time = Arc::new(Mutex::new(KeptTime::new()));
    let gate_arc = Arc::new(Mutex::new(gate));

    // Subscribe to Redis cancel channel + check persistent cancel key immediately (keyed by run + nonce).
    let mut redis_cancel_rx = deps
        .cancel_subscriber
        .register_attempt(&flow_run_id, &enqueue_nonce)
        .await;
    let cleanup_guard = RunCleanupGuard {
        deps,
        flow_run_id: flow_run_id.clone(),
        enqueue_nonce: enqueue_nonce.clone(),
    };

    // Bridge Redis cancel and reserve-phase `cut_off_rx` into `abort_tx`.
    let abort_tx_sig = abort_tx.clone();
    let cancelled_flag = Arc::new(AtomicBool::new(false));
    let cancelled_flag_sig = Arc::clone(&cancelled_flag);
    let cut_off_reason = Arc::new(Mutex::new(None::<WorkerEnd>));
    let cut_off_reason_sig = Arc::clone(&cut_off_reason);
    // R1c.8: Keep watching `redis_cancel_rx` even AFTER `cut_off_rx` fires so a user
    // cancel arriving during shutdown unwind still wins over `give_back_run`.
    let signal_task = AbortOnDrop(Some(tokio::spawn(async move {
        let mut cut_off_seen = false;
        loop {
            if *redis_cancel_rx.borrow() {
                cancelled_flag_sig.store(true, Ordering::SeqCst);
                let _ = abort_tx_sig.send(true);
                return;
            }
            if !cut_off_seen {
                if let Some(why) = *cut_off_rx.borrow() {
                    cut_off_seen = true;
                    *cut_off_reason_sig.lock().expect("cut_off lock") = Some(why);
                    let _ = abort_tx_sig.send(true);
                    continue;
                }
                tokio::select! {
                    ch = redis_cancel_rx.changed() => {
                        if ch.is_err() {
                            if !cut_off_seen {
                                let _ = cut_off_rx.changed().await;
                                if let Some(why) = *cut_off_rx.borrow() {
                                    *cut_off_reason_sig.lock().expect("cut_off lock") = Some(why);
                                    let _ = abort_tx_sig.send(true);
                                }
                            }
                            return;
                        }
                    }
                    ch = cut_off_rx.changed() => {
                        if ch.is_err() {
                            cut_off_seen = true;
                        }
                    }
                }
            } else if redis_cancel_rx.changed().await.is_err() {
                return;
            }
        }
    })));

    // Prepare snapshot, run graph upgrades, compute config hashes, and resolve manifest secrets.
    let manifest_secrets = deps
        .manifest_secret_inputs
        .clone()
        .unwrap_or_else(default_manifest_secret_inputs);
    let prep = load_snapshot_for_run_with_manifests(
        &run,
        deps.run_source.as_ref(),
        deps.svc_client.as_ref(),
        &deps.metrics,
        &manifest_secrets,
    )
    .await;

    let mut payload_sink_opt: Option<Arc<WorkerVertexPayloadSink>> = None;
    let mut final_cut_off: Option<WorkerEnd> = None;

    let final_status = match prep {
        SnapshotPrepOutcome::ValidationFailed(errs) => {
            let msg = run_log.redact_text(
                &serde_json::to_string(&errs)
                    .unwrap_or_else(|_| "snapshot validation failed".to_string()),
            );
            let mut err = TerminalErrorBody::simple(
                "ValidationError",
                msg.chars().take(2000).collect::<String>(),
            );
            err.details = serde_json::to_value(errs).ok();
            finalize_terminal(deps, &run, &enqueue_nonce, "FAILED", None, Some(err), 0, &gate_arc, &run_log).await
        }
        SnapshotPrepOutcome::InfraError {
            code: _,
            error_type,
            message,
            retryable,
        } => {
            let safe_msg = run_log.redact_text(&message);
            // Point 5: retryable InfraErrors (vault locked, svc away, `newer` step) retry when budget allows.
            if retryable && should_auto_retry(run.auto_retry, run.attempt, run.max_retries) {
                let delay_s = compute_backoff_seconds(
                    run.attempt + 1,
                    deps.config.retry_jitter_ratio,
                    None,
                );
                match write_terminal_with_retry(
                    || {
                        deps.run_source.reset_for_retry(
                            &flow_run_id,
                            &enqueue_nonce,
                            None,
                            delay_s.saturating_mul(1000),
                            0,
                        )
                    },
                    &run_log,
                    &flow_run_id,
                    TERMINAL_WRITE_RETRY_DELAYS_MS,
                )
                .await
                {
                    Ok(Some(_)) => {
                        gate_arc.lock().expect("gate lock").drop_event();
                        cleanup_run(cleanup_guard, heartbeat_guard, signal_task, None, None).await;
                        deps.metrics.record_run_duration("RETRIED", &run.organization_id, started.elapsed().as_secs_f64());
                        deps.metrics.inc_job_processed("RETRIED");
                        return "RETRIED".to_string();
                    }
                    Ok(None) => {
                        // S2: reset_for_retry refuses when cancelRequestedAt is set or ownership moved.
                        run_log.warn(
                            "retry_refused_cancelled_or_stale",
                            json!({ "flowRunId": flow_run_id }),
                        );
                        let s = finalize_terminal(deps, &run, &enqueue_nonce, "CANCELLED", None, None, 0, &gate_arc, &run_log).await;
                        cleanup_run(cleanup_guard, heartbeat_guard, signal_task, None, None).await;
                        deps.metrics.record_run_duration(&s, &run.organization_id, started.elapsed().as_secs_f64());
                        deps.metrics.inc_job_processed(&s);
                        return s;
                    }
                    Err(_) => {}
                }
            }
            let err = TerminalErrorBody::simple(
                error_type.chars().take(64).collect::<String>(),
                safe_msg.chars().take(2000).collect::<String>(),
            );
            finalize_terminal(deps, &run, &enqueue_nonce, "FAILED", None, Some(err), 0, &gate_arc, &run_log).await
        }
        SnapshotPrepOutcome::Ready(prepared) => {
            // Register run-scoped secrets ONLY on `run_log`.
            run_log.register_secrets(prepared.snapshot.secrets.iter().map(String::as_str));
            for v in prepared.secret_values_by_ref_id.values() {
                run_log.register_secret(v);
            }

            // Persist vertex config hashes inside a spawned task so any panic is caught (Point 4).
            let rs_hash = Arc::clone(&deps.run_source);
            let fid_hash = flow_run_id.clone();
            let nonce_hash = enqueue_nonce.clone();
            let hashes_c = prepared.vertex_config_hashes.clone();
            let hash_res = AbortOnDrop(Some(tokio::spawn(async move {
                rs_hash
                    .persist_vertex_config_hashes(&fid_hash, &nonce_hash, &hashes_c)
                    .await
            })))
            .wait()
            .await;
            if let Err(join_err) = hash_res {
                let msg = if join_err.is_panic() {
                    "panic while persisting vertex config hashes".to_string()
                } else {
                    join_err.to_string()
                };
                run_log.error("run_panicked", json!({ "flowRunId": flow_run_id, "err": msg }));
                let err = TerminalErrorBody::simple("PanicError", msg);
                let s = finalize_terminal(deps, &run, &enqueue_nonce, "FAILED", None, Some(err), 0, &gate_arc, &run_log).await;
                cleanup_run(cleanup_guard, heartbeat_guard, signal_task, None, None).await;
                deps.metrics.record_run_duration(&s, &run.organization_id, started.elapsed().as_secs_f64());
                deps.metrics.inc_job_processed(&s);
                return s;
            }

            // Wire live event callback: track in-flight vertices -> KeptTime -> RunFinishedGate -> RedisRunEventEmitter.
            let in_flight_vertices: Arc<Mutex<HashSet<String>>> =
                Arc::new(Mutex::new(HashSet::new()));
            let in_flight_cb = Arc::clone(&in_flight_vertices);
            let kt_cb = Arc::clone(&kept_time);
            let gate_cb = Arc::clone(&gate_arc);
            let emitter_cb = deps.event_emitter.clone();
            let log_cb = run_log.clone();
            let event_callback: Arc<dyn Fn(&RunEvent) + Send + Sync> = Arc::new(move |ev: &RunEvent| {
                note_in_flight(ev, &mut in_flight_cb.lock().expect("in_flight lock"));
                kt_cb.lock().expect("kept time lock").observe(ev);
                let forward = gate_cb.lock().expect("gate lock").filter(ev);
                if forward {
                    if let Some(ref emitter) = emitter_cb {
                        emitter.emit(ev, &log_cb);
                    }
                }
            });

            let content_block_callback: Option<Arc<dyn Fn(&Value) + Send + Sync>> =
                deps.event_emitter.clone().map(|emitter| {
                    let log_c = run_log.clone();
                    Arc::new(move |ev: &Value| {
                        emitter.emit_raw_json(ev, &log_c);
                    }) as Arc<dyn Fn(&Value) + Send + Sync>
                });
            let log_stream_callback: Option<Arc<dyn Fn(&Value) + Send + Sync>> =
                deps.event_emitter.clone().map(|emitter| {
                    let log_c = run_log.clone();
                    Arc::new(move |ev: &Value| {
                        emitter.emit_raw_json(ev, &log_c);
                    }) as Arc<dyn Fn(&Value) + Send + Sync>
                });
            let vlog_c = run_log.clone();
            let vertex_log_callback: Option<Arc<dyn Fn(&str, &str, &str, Option<&Value>) + Send + Sync>> =
                Some(Arc::new(move |vid: &str, level: &str, msg: &str, details: Option<&Value>| {
                    let fields = json!({
                        "vertexId": vid,
                        "kind": "vertex-log",
                        "details": details,
                    });
                    match level {
                        "debug" => vlog_c.info(msg, fields),
                        "warn" => vlog_c.warn(msg, fields),
                        "error" => vlog_c.error(msg, fields),
                        _ => vlog_c.info(msg, fields),
                    }
                }));

            // Point 1: WriteGuard calling heartbeat.confirm + begin_writing(harmless).
            let write_guard = Arc::new(RunWriteGuard {
                run_source: Arc::clone(&deps.run_source),
                flow_run_id: flow_run_id.clone(),
                enqueue_nonce: enqueue_nonce.clone(),
                heartbeat: heartbeat.clone(),
                cancel_rx: abort_rx.clone(),
                record_state: tokio::sync::Mutex::new(WriteRecordState::default()),
                taken_over: AtomicBool::new(false),
                did_harmless_write: AtomicBool::new(false),
            });

            // Point 6: Wire all runtime service adapters into EngineOptions.
            let cred_adapter: Option<Arc<dyn CredentialResolver>> =
                deps.connector_resolver.clone().map(|r| {
                    Arc::new(HidingCredentialResolver {
                        inner: Arc::new(r),
                        run_log: run_log.clone(),
                    }) as Arc<dyn CredentialResolver>
                });
            let payload_sink: Option<Arc<WorkerVertexPayloadSink>> = deps
                .svc_client
                .clone()
                .map(|svc| Arc::new(WorkerVertexPayloadSink::new(svc, flow_run_id.clone(), run_log.clone())));
            payload_sink_opt = payload_sink.clone();
            let vp_trait: Option<Arc<dyn VertexPayloadSink>> =
                payload_sink.clone().map(|s| s as Arc<dyn VertexPayloadSink>);
            let tier_resolver = deps.tier_model_resolver.clone().or_else(|| {
                deps.svc_client.clone().map(|svc| {
                    Arc::new(crate::services::WorkerTierModelResolver::new(svc, flow_run_id.clone()))
                        as Arc<dyn TierModelResolver>
                })
            });
            let budget_checker: Option<Arc<dyn kf_engine::runtime_services::BudgetChecker>> =
                deps.svc_client.clone().map(|svc| {
                    Arc::new(crate::services::WorkerBudgetChecker::new(
                        svc,
                        flow_run_id.clone(),
                        run.organization_id.clone(),
                    )) as Arc<dyn kf_engine::runtime_services::BudgetChecker>
                });

            let run_timeout_s = run
                .timeout_seconds
                .unwrap_or(deps.config.max_run_timeout_s)
                .min(deps.config.max_run_timeout_s);
            let shared_effect_scope = kf_engine::repeat_safety::EffectScope::root();
            let live_outputs: Arc<
                Mutex<BTreeMap<String, BTreeMap<String, kf_engine::raw_json::RawJson>>>,
            > = Arc::new(Mutex::new(BTreeMap::new()));
            let opts = EngineOptions {
                allow_insecure_http: deps.config.allow_insecure_http,
                allow_private_ips: deps.config.allow_private_ips,
                extra_ca_cert_der: deps.config.extra_ca_cert_der.clone(),
                cancel_rx: Some(abort_rx.clone()),
                run_timeout_ms: Some(run_timeout_s.saturating_mul(1000)),
                step_timeout_ms: Some(kf_engine::engine::resolve_max_vertex_timeout_ms()),
                org_id: Some(run.organization_id.clone()),
                flow_id: Some(run.flow_id.clone()),
                session_id: run.session_id.clone(),
                event_callback: Some(event_callback),
                artifact_store: deps.artifact_store.clone(),
                write_guard: Some(write_guard.clone()),
                credential_resolver: cred_adapter,
                tier_model_resolver: tier_resolver,
                circuit_breaker: deps.circuit_breaker.clone(),
                budget_checker,
                content_block_callback,
                log_stream_callback,
                vertex_log_callback,
                conversation_store: deps.conversation_store.clone(),
                vertex_payload_sink: vp_trait,
                rate_limiter: deps.rate_limiter.clone(),
                secret_values_by_ref_id: prepared.secret_values_by_ref_id.clone(),
                secret_inputs_by_component: manifest_secrets,
                actor_user_id: run.actor_user_id.clone(),
                memory_budget: Some(default_worker_memory_budget()),
                run_secrets: Some(run_log.shared_secrets()),
                effect_scope: Some(Arc::clone(&shared_effect_scope)),
                live_outputs: Some(Arc::clone(&live_outputs)),
                ..EngineOptions::default()
            };

            let node_ids: Vec<String> = prepared.snapshot.nodes.iter().map(|n| n.id.clone()).collect();
            let node_id_set: HashSet<&str> = node_ids.iter().map(String::as_str).collect();
            let loop_pairs: Vec<kf_engine::loop_body::LoopPair> = prepared
                .snapshot
                .nodes
                .iter()
                .filter(|n| n.component_id == "core.loop")
                .filter_map(|n| {
                    let eid = n.data.get("endVertexId").and_then(Value::as_str)?;
                    if !eid.is_empty() && node_id_set.contains(eid) {
                        Some(kf_engine::loop_body::LoopPair {
                            loop_id: n.id.clone(),
                            end_id: eid.to_string(),
                        })
                    } else {
                        None
                    }
                })
                .collect();
            let snapshot_edges_for_retry = prepared.snapshot.edges.clone();
            let flow_scope_graph = kf_engine::loop_body::ScopeGraph::for_flow(
                &node_ids,
                loop_pairs,
                &snapshot_edges_for_retry,
            );

            let snap_exec = prepared.snapshot;
            let timeout_ms = run_timeout_s.saturating_mul(1000);
            let exec_handle = AbortOnDrop(Some(tokio::spawn(async move {
                let prepared_replies = HashMap::new();
                execute_run(&snap_exec, &prepared_replies, &opts).await
            })));
            let (settled_join, timed_out_by_handler) =
                run_until_stopped(exec_handle, Duration::from_millis(timeout_ms), Duration::from_millis(deps.config.abort_grace_ms), &abort_tx).await;

            let mut result: RunResult = match settled_join {
                Some(Ok(r)) => r,
                Some(Err(join_err)) => {
                    let msg = if join_err.is_panic() {
                        "run panicked during execution".to_string()
                    } else {
                        join_err.to_string()
                    };
                    run_log.error("run_panicked", json!({ "flowRunId": flow_run_id, "err": msg }));
                    let err = TerminalErrorBody::simple("PanicError", msg);
                    let s = finalize_terminal(deps, &run, &enqueue_nonce, "FAILED", None, Some(err), 0, &gate_arc, &run_log).await;
                    cleanup_run(cleanup_guard, heartbeat_guard, signal_task, payload_sink_opt, None).await;
                    deps.metrics.record_run_duration(&s, &run.organization_id, started.elapsed().as_secs_f64());
                    deps.metrics.inc_job_processed(&s);
                    return s;
                }
                None => {
                    let in_flight: HashSet<String> = in_flight_vertices
                        .lock()
                        .expect("in_flight lock")
                        .iter()
                        .cloned()
                        .collect();
                    let status = if cancelled_flag.load(Ordering::SeqCst) {
                        "CANCELLED"
                    } else if timed_out_by_handler {
                        "TIMED_OUT"
                    } else {
                        "FAILED"
                    };
                    let err_msg = if timed_out_by_handler {
                        format!("exceeded {run_timeout_s}s")
                    } else {
                        "run aborted after grace period".to_string()
                    };
                    run_log.warn(
                        "run_aborted_after_grace",
                        json!({
                            "flowRunId": flow_run_id,
                            "status": status,
                            "graceMs": deps.config.abort_grace_ms,
                            "inFlightUnsafe": in_flight.len(),
                        }),
                    );
                    let taken_over = heartbeat.is_lost() || write_guard.taken_over.load(Ordering::SeqCst);
                    RunResult { taken_over, ..cut_off_result(status, err_msg, in_flight, &shared_effect_scope, &live_outputs) }
                }
            };
            if timed_out_by_handler
                && result.status == "CANCELLED"
                && !cancelled_flag.load(Ordering::SeqCst)
                && !heartbeat.is_lost()
                && cut_off_reason.lock().expect("cut_off lock").is_none()
            {
                result.status = "TIMED_OUT".to_string();
                if result.error.is_none() {
                    result.error = Some(format!("exceeded {run_timeout_s}s"));
                }
            }

            // Ownership lost mid-run -> do NOT write terminal status or emit run-finished.
            if heartbeat.is_lost() || write_guard.taken_over.load(Ordering::SeqCst) || result.taken_over {
                gate_arc.lock().expect("gate lock").drop_event();
                cleanup_run(cleanup_guard, heartbeat_guard, signal_task, payload_sink_opt, None).await;
                deps.metrics.inc_job_dropped("heartbeat_lost");
                return "LOST".to_string();
            }

            // Point 3: Reserve-phase cut-off handling matching `handler.ts::endCutOff`.
            let cut_off_opt = *cut_off_reason.lock().expect("cut_off lock");
            final_cut_off = cut_off_opt;
            let is_cancelled = cancelled_flag.load(Ordering::SeqCst);
            if let Some(why) = cut_off_opt {
                if !is_cancelled && result.status != "SUCCEEDED" {
                    let did_harmless = write_guard.did_harmless_write.load(Ordering::SeqCst);
                    let counts = why == WorkerEnd::Failed || did_harmless;
                    let too_often = if !counts {
                        write_terminal_with_retry(
                            || deps.run_source.times_lost(&flow_run_id, &enqueue_nonce),
                            &run_log,
                            &flow_run_id,
                            TERMINAL_WRITE_RETRY_DELAYS_MS,
                        )
                        .await
                        .unwrap_or(0)
                            >= MAX_TIMES_GIVEN_BACK
                    } else {
                        false
                    };
                    let as_new_attempt = counts || too_often;
                    let may_go_back =
                        !as_new_attempt || should_auto_retry(run.auto_retry, run.attempt, run.max_retries);
                    let stop_pairs = vec![(flow_run_id.clone(), enqueue_nonce.clone())];
                    let mut refused = false;
                    if may_go_back && !cancelled_flag.load(Ordering::SeqCst) {
                        let _ = write_terminal_with_retry(
                            || deps.run_source.record_stop(&stop_pairs),
                            &run_log,
                            &flow_run_id,
                            TERMINAL_WRITE_RETRY_DELAYS_MS,
                        )
                        .await;
                        if !cancelled_flag.load(Ordering::SeqCst) {
                            match write_terminal_with_retry(
                                || {
                                    deps.run_source
                                        .give_back_run(&flow_run_id, &enqueue_nonce, as_new_attempt)
                                },
                                &run_log,
                                &flow_run_id,
                                TERMINAL_WRITE_RETRY_DELAYS_MS,
                            )
                            .await
                            {
                                Ok(true) => {
                                    if let Some(ref wr) = deps.wake_redis {
                                        wake_workers(wr, &deps.config.tiers, &run_log).await;
                                    }
                                    gate_arc.lock().expect("gate lock").drop_event();
                                    cleanup_run(
                                        cleanup_guard,
                                        heartbeat_guard,
                                        signal_task,
                                        payload_sink_opt,
                                        Some(deps.config.shutdown_drain_timeout_ms / 3),
                                    )
                                    .await;
                                    deps.metrics.inc_job_processed("GIVEN_BACK");
                                    return "GIVEN_BACK".to_string();
                                }
                                _ => {
                                    refused = true;
                                }
                            }
                        }
                    }
                    // Refused because it may have written or cancelRequestedAt was set in Postgres.
                    let db_cancelled = if refused && !cancelled_flag.load(Ordering::SeqCst) {
                        deps.run_source
                            .load_run(&flow_run_id, &enqueue_nonce)
                            .await
                            .ok()
                            .flatten()
                            .is_some_and(|now| now.cancel_requested_at.is_some())
                    } else {
                        false
                    };
                    let cancelled_now = cancelled_flag.load(Ordering::SeqCst) || db_cancelled;
                    let err = if cancelled_now {
                        None
                    } else {
                        Some(cut_off_error(why, may_go_back, too_often))
                    };
                    let st_str = if cancelled_now {
                        "CANCELLED"
                    } else {
                        "FAILED"
                    };
                    let s = finalize_terminal(deps, &run, &enqueue_nonce, st_str, None, err, 0, &gate_arc, &run_log).await;
                    cleanup_run(
                        cleanup_guard,
                        heartbeat_guard,
                        signal_task,
                        payload_sink_opt,
                        Some(deps.config.shutdown_drain_timeout_ms / 3),
                    )
                    .await;
                    deps.metrics.record_run_duration(&s, &run.organization_id, started.elapsed().as_secs_f64());
                    deps.metrics.inc_job_processed(&s);
                    return s;
                }
            }

            // Compute kept compute ms across completed vertices.
            let built_ids: Vec<String> = result.outputs.keys().cloned().collect();
            let kept_ms = kept_time.lock().expect("kept time lock").ms_of(&built_ids);

            // Point 6: Post recorded artifacts to `svc` (with fallback queue) and substitute IDs.
            let mut artifact_subs: HashMap<String, String> = HashMap::new();
            if !result.recorded_artifacts.is_empty() {
                if let Some(ref svc) = deps.svc_client {
                    let entries: Vec<ArtifactRecordEntry> = result
                        .recorded_artifacts
                        .iter()
                        .map(ArtifactRecordEntry::from)
                        .collect();
                    match svc.post_artifacts(&run.flow_run_id, &entries).await {
                        Ok(subs) => {
                            for s in subs {
                                artifact_subs.insert(s.placeholder_id, s.run_artifact_id);
                            }
                        }
                        Err(err) => {
                            run_log.warn(
                                "artifact_post_failed_spilling_fallback",
                                json!({ "flowRunId": run.flow_run_id, "err": err.to_string() }),
                            );
                            if let Err(fb_err) = persist_artifact_fallback(
                                std::path::Path::new(&deps.config.artifact_fallback_dir),
                                &run.flow_run_id,
                                &run.organization_id,
                                &entries,
                            )
                            .await
                            {
                                run_log.error(
                                    "artifact_fallback_persist_failed",
                                    json!({ "flowRunId": run.flow_run_id, "err": fb_err.to_string() }),
                                );
                            }
                        }
                    }
                }
            }

            // Point 2 + Job 31.4: Gate auto-retry strictly on retryable unhandled failures (or
            // TIMED_OUT without kept outputs), no unsafe write repeat, and no fallback write.
            let unhandled_failures: Vec<&VertexFailure> =
                result.failures.iter().filter(|f| !f.handled).collect();
            let failed_ids: HashSet<String> = unhandled_failures
                .iter()
                .map(|f| f.vertex_id.clone())
                .collect();
            let mut eff_cancelled =
                is_cancelled || cancelled_flag.load(Ordering::SeqCst) || result.status == "CANCELLED";
            if !eff_cancelled
                && matches!(result.status.as_str(), "FAILED" | "TIMED_OUT")
                && should_auto_retry(run.auto_retry, run.attempt, run.max_retries)
            {
                let is_timed_out = result.status == "TIMED_OUT";
                let any_retryable = is_timed_out || unhandled_failures.iter().any(|f| f.retryable);
                if !any_retryable {
                    run_log.info(
                        "skipping_retry_no_retryable_failure",
                        json!({ "flowRunId": flow_run_id, "failures": unhandled_failures.len() }),
                    );
                } else {
                    let seed = if is_timed_out {
                        None
                    } else {
                        build_retry_seed_outputs(
                            &result.outputs,
                            &failed_ids,
                            &result.masked_seeds,
                            &result.reduced_outputs,
                        )
                    };
                    let retry_kept_ms = if is_timed_out { 0 } else { kept_ms };
                    let seeded_keys: HashSet<String> = seed
                        .as_ref()
                        .and_then(Value::as_object)
                        .map(|m| m.keys().cloned().collect())
                        .unwrap_or_default();
                    let would_repeat: Vec<&String> = result
                        .unsafe_steps
                        .iter()
                        .filter(|id| !seeded_keys.contains(*id))
                        .collect();
                    let (handled_steps, handled_loops) =
                        gate_arc.lock().expect("gate lock").handled_failures();
                    let replaced = replaced_and_done(
                        &handled_steps,
                        &handled_loops,
                        &flow_scope_graph,
                        &snapshot_edges_for_retry,
                        &seeded_keys,
                    );
                    let fallback_wrote: Vec<&String> = replaced
                        .iter()
                        .filter(|id| result.changing_steps.contains(*id))
                        .collect();
                    if cancelled_flag.load(Ordering::SeqCst) {
                        run_log.info(
                            "skipping_retry_cancelled",
                            json!({ "flowRunId": flow_run_id }),
                        );
                        eff_cancelled = true;
                    } else if !would_repeat.is_empty() {
                        run_log.info(
                            "skipping_retry_would_repeat_writes",
                            json!({ "flowRunId": flow_run_id, "vertexIds": would_repeat }),
                        );
                    } else if !fallback_wrote.is_empty() {
                        run_log.info(
                            "skipping_retry_fallback_has_written",
                            json!({
                                "flowRunId": flow_run_id,
                                "vertexIds": handled_steps,
                                "changingSteps": fallback_wrote,
                            }),
                        );
                    } else {
                        let retry_after_ms = if is_timed_out {
                            None
                        } else {
                            longest_vendor_retry_after_ms(&unhandled_failures)
                        };
                        let delay_s = compute_backoff_seconds(
                            run.attempt + 1,
                            deps.config.retry_jitter_ratio,
                            retry_after_ms,
                        );
                        match write_terminal_with_retry(
                            || {
                                deps.run_source.reset_for_retry(
                                    &flow_run_id,
                                    &enqueue_nonce,
                                    seed.clone(),
                                    delay_s.saturating_mul(1000),
                                    retry_kept_ms,
                                )
                            },
                            &run_log,
                            &flow_run_id,
                            TERMINAL_WRITE_RETRY_DELAYS_MS,
                        )
                        .await
                        {
                            Ok(Some(_next_nonce)) => {
                                gate_arc.lock().expect("gate lock").drop_event();
                                cleanup_run(cleanup_guard, heartbeat_guard, signal_task, payload_sink_opt, None).await;
                                deps.metrics.record_run_duration("RETRIED", &run.organization_id, started.elapsed().as_secs_f64());
                                deps.metrics.inc_job_processed("RETRIED");
                                return "RETRIED".to_string();
                            }
                            Ok(None) => {
                                // S2: reset_for_retry refuses when cancelRequestedAt is set or ownership moved.
                                run_log.warn(
                                    "retry_refused_cancelled_or_stale",
                                    json!({ "flowRunId": flow_run_id }),
                                );
                                let s = finalize_terminal(deps, &run, &enqueue_nonce, "CANCELLED", None, None, retry_kept_ms, &gate_arc, &run_log).await;
                                cleanup_run(cleanup_guard, heartbeat_guard, signal_task, payload_sink_opt, None).await;
                                deps.metrics.record_run_duration(&s, &run.organization_id, started.elapsed().as_secs_f64());
                                deps.metrics.inc_job_processed(&s);
                                return s;
                            }
                            Err(_) => {}
                        }
                    }
                }
            }

            let status = if eff_cancelled {
                "CANCELLED"
            } else {
                match result.status.as_str() {
                    "SUCCEEDED" => "SUCCEEDED",
                    "CANCELLED" => "CANCELLED",
                    "TIMED_OUT" => "TIMED_OUT",
                    _ => "FAILED",
                }
            };

            // Point 9: Field-by-field match with Node `buildTerminalRunError`.
            let err_body = if status == "FAILED" {
                if let Some(f) = unhandled_failures.first() {
                    let msg = run_log.redact_text(&f.message);
                    let umsg = f.user_message.as_deref().map(|u| run_log.redact_text(u));
                    Some(TerminalErrorBody::from_vertex_failure(
                        f.error_type.clone(),
                        f.code.clone(),
                        msg.chars().take(2000).collect::<String>(),
                        f.retryable,
                        umsg,
                        f.vertex_id.clone(),
                        f.component_type.clone(),
                    ))
                } else {
                    result.error.as_deref().map(|raw| {
                        TerminalErrorBody::simple(
                            "EngineError",
                            run_log.redact_text(raw).chars().take(2000).collect::<String>(),
                        )
                    })
                }
            } else if status == "TIMED_OUT" {
                Some(TerminalErrorBody::simple(
                    "timeout",
                    format!("exceeded {run_timeout_s}s"),
                ))
            } else if status == "CANCELLED" {
                result.error.as_deref().map(|raw| {
                    TerminalErrorBody::simple(
                        "CancelledError",
                        run_log.redact_text(raw).chars().take(2000).collect::<String>(),
                    )
                })
            } else {
                None
            };

            // Serialize redacted outputs and substitute real artifact IDs.
            let out_map = outputs_for_svc(&result.outputs, &artifact_subs, &run_log);

            let final_result = build_final_run_result(
                out_map,
                result.halt_vertex_id.as_deref(),
                status == "SUCCEEDED",
                &result.failures,
                &result.reduced_outputs,
                &result.masked_seeds,
                &result.unsafe_steps,
                &run_log,
            );

            let result_opt = if status == "TIMED_OUT" {
                None
            } else {
                Some(final_result)
            };

            finalize_terminal(
                deps,
                &run,
                &enqueue_nonce,
                status,
                result_opt,
                err_body,
                kept_ms,
                &gate_arc,
                &run_log,
            )
            .await
        }
    };

    let drain_ms = final_cut_off.map(|_| deps.config.shutdown_drain_timeout_ms / 3);
    cleanup_run(cleanup_guard, heartbeat_guard, signal_task, payload_sink_opt, drain_ms).await;
    deps.metrics
        .record_run_duration(&final_status, &run.organization_id, started.elapsed().as_secs_f64());
    deps.metrics.inc_job_processed(&final_status);
    final_status
}

async fn cleanup_run(
    cleanup_guard: RunCleanupGuard<'_>,
    heartbeat_guard: HeartbeatGuard,
    signal_task: AbortOnDrop<()>,
    payload_sink: Option<Arc<WorkerVertexPayloadSink>>,
    payload_timeout_ms: Option<u64>,
) {
    drop(heartbeat_guard);
    drop(signal_task);
    if let Some(sink) = payload_sink {
        sink.drain(payload_timeout_ms).await;
    }
    drop(cleanup_guard);
}

/// Port of `runner/src/worker/handler.ts::replacedAndDone`.
fn replaced_and_done(
    handled_steps: &[String],
    handled_loops: &[String],
    graph: &kf_engine::loop_body::ScopeGraph,
    edges: &[kf_engine::engine::SnapshotEdge],
    seeded_keys: &HashSet<String>,
) -> HashSet<String> {
    let mut out = steps_after(handled_steps, graph, edges);
    for loop_id in handled_loops {
        if !seeded_keys.contains(loop_id) {
            out.insert(loop_id.clone());
        }
    }
    out
}

/// Port of `runner/src/worker/handler.ts::stepsAfter`.
fn steps_after(
    vertex_ids: &[String],
    graph: &kf_engine::loop_body::ScopeGraph,
    edges: &[kf_engine::engine::SnapshotEdge],
) -> HashSet<String> {
    let mut outgoing: HashMap<&str, Vec<&str>> = HashMap::new();
    for e in edges {
        outgoing
            .entry(e.source.as_str())
            .or_default()
            .push(e.target.as_str());
    }
    let mut reached: HashSet<String> = HashSet::new();
    let mut stack: Vec<String> = vertex_ids.to_vec();
    while let Some(id) = stack.pop() {
        let mut next_ids: Vec<String> = outgoing
            .get(id.as_str())
            .map(|v| v.iter().map(|s| (*s).to_string()).collect())
            .unwrap_or_default();
        // The loops around the first steps are not behind them: those steps failed there.
        if reached.contains(&id) {
            for lp in graph.loop_pairs() {
                if graph.body_of(&lp.loop_id).is_some_and(|b| b.contains(&id)) {
                    next_ids.push(lp.loop_id.clone());
                }
            }
        }
        for after in next_ids {
            if reached.insert(after.clone()) {
                stack.push(after);
            }
        }
    }
    reached
}

#[allow(clippy::too_many_arguments)]
async fn finalize_terminal(
    deps: &HandlerDeps,
    run: &crate::run_source::FlowRunRecord,
    enqueue_nonce: &str,
    status: &str,
    result_val: Option<Value>,
    error: Option<TerminalErrorBody>,
    kept_compute_ms: u64,
    gate_arc: &Arc<Mutex<RunFinishedGate>>,
    run_log: &WorkerLogger,
) -> String {
    let ended_at = std::time::Instant::now();
    let finished_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let base_outcome = TerminalOutcome {
        flow_run_id: run.flow_run_id.clone(),
        enqueue_nonce: enqueue_nonce.to_string(),
        status: status.to_string(),
        finished_at: finished_at.clone(),
        result: result_val,
        error: error.clone(),
        kept_compute_ms,
        ended_ms_ago: 0,
    };
    let wrote = write_terminal_with_retry(
        || {
            let mut o = base_outcome.clone();
            o.ended_ms_ago = ended_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
            deps.run_source.finish_run(o)
        },
        run_log,
        &run.flow_run_id,
        TERMINAL_WRITE_RETRY_DELAYS_MS,
    )
    .await;

    match wrote {
        Ok(Some(_)) => {
            let mut run_finished_sent = false;
            let released_ev = gate_arc.lock().expect("gate lock").release(status);
            if let Some(ev) = released_ev {
                if let Some(ref emitter) = deps.event_emitter {
                    run_finished_sent = emitter.emit_sync(&ev, run_log).await.is_ok();
                }
            }
            if let Some(ref notifier) = deps.terminal_notifier {
                let body = TerminalEventBody {
                    organization_id: run.organization_id.clone(),
                    flow_id: run.flow_id.clone(),
                    flow_name: run.flow_name.clone(),
                    status: status.to_string(),
                    error_type: error.as_ref().map(|e| e.error_type.chars().take(64).collect()),
                    error_message: error.as_ref().map(|e| e.message.chars().take(2000).collect()),
                    finished_at,
                    run_finished_sent: Some(run_finished_sent),
                };
                notifier.post_terminal(&run.flow_run_id, &body).await;
            }
            status.to_string()
        }
        Ok(None) => {
            gate_arc.lock().expect("gate lock").drop_event();
            run_log.warn(
                "terminal_write_skipped_stale",
                json!({ "flowRunId": run.flow_run_id }),
            );
            "STALE".to_string()
        }
        Err(err) => {
            gate_arc.lock().expect("gate lock").drop_event();
            run_log.error(
                "terminal_write_failed",
                json!({ "flowRunId": run.flow_run_id, "err": err.to_string() }),
            );
            "ERROR".to_string()
        }
    }
}
