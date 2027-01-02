//! One run of an On-Prem Agent, from the claim to the report.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use kf_engine::engine::{EngineOptions, RunEvent, RunResult, RunSnapshot, SnapshotEdge, SnapshotNode, execute_run, secret_outputs_by_step};
use kf_engine::raw_json::{DEFAULT_MAX_DEPTH, RawJson, check_value_depth};
use kf_engine::repeat_safety::EffectScope;
use kf_engine::runtime_services::{BudgetChecker, BudgetExceededError, CredentialError, CredentialResolver, ResolvedConnectorCreds};
use kf_wire::AgentRunSnapshotV1;
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::MissedTickBehavior;

use super::Settings;
use super::cloud::{CloudClient, CloudError, Report, SecretsError, checked_snapshot};
use super::log_batcher::{LogBatcher, LogEntry};
use crate::handler::{AbortOnDrop, HidingCredentialResolver, build_final_run_result, cut_off_result, default_worker_memory_budget, note_in_flight, outputs_for_svc, run_until_stopped};
use crate::logging::WorkerLogger;
use crate::services::S3ArtifactStore;
use crate::snapshot::{SecretBinding, default_manifest_secret_inputs, parse_nodes_and_edges, reused_steps, secret_inputs_of, unfit_step};
use crate::svc_client::ArtifactRecordEntry;

pub struct Dispatcher {
    pub cloud: Arc<CloudClient>,
    pub settings: Settings,
    pub log: WorkerLogger,
    pub slots: Arc<Semaphore>,
    /// The runs that are at work here. The cloud can announce one twice.
    pub at_work: Mutex<HashSet<String>>,
    /// No more runs are taken.
    pub is_leaving: AtomicBool,
    /// The cloud does not know the session any more.
    pub rejected: tokio::sync::Notify,
}

struct AtWork {
    dispatcher: Arc<Dispatcher>,
    run: String,
    _slot: OwnedSemaphorePermit,
}

impl Drop for AtWork {
    fn drop(&mut self) {
        self.dispatcher.at_work.lock().expect("runs at work").remove(&self.run);
    }
}

/// A run that has ended before its first step.
struct NotStarted {
    kind: &'static str,
    message: String,
    /// Worth another run.
    may_pass: bool,
}

impl NotStarted {
    fn wrong(message: impl Into<String>) -> Self {
        Self { kind: "engine_error", message: message.into(), may_pass: false }
    }

    fn no_secret(message: impl Into<String>, may_pass: bool) -> Self {
        Self { kind: "secret_unavailable", message: message.into(), may_pass }
    }
}

/// Why a run has to stop before its end.
#[derive(Default)]
struct Stopped {
    /// The user wants it.
    is_cancelled: AtomicBool,
    /// The cloud has given the run to another worker.
    is_gone: AtomicBool,
    /// Its end is being reported already.
    is_over: AtomicBool,
}

/// What steps ask the cloud for.
#[derive(Clone)]
struct RunServices {
    cloud: Arc<CloudClient>,
    run: String,
    attempt: Option<u64>,
    organization_id: String,
}

#[async_trait]
impl CredentialResolver for RunServices {
    async fn resolve(&self, connector_instance_id: &str, _: &str) -> Result<ResolvedConnectorCreds, CredentialError> {
        self.cloud.credentials(&self.run, self.attempt, connector_instance_id).await
    }
}

#[async_trait]
impl BudgetChecker for RunServices {
    async fn assert_can_proceed(&self) -> Result<(), BudgetExceededError> {
        match self.cloud.may_spend(&self.run).await {
            true => Ok(()),
            false => Err(BudgetExceededError::new(&self.organization_id)),
        }
    }
}

impl Dispatcher {
    /// Takes a run that the cloud has announced, if there is room for it. Otherwise the cloud offers it again.
    pub fn assign(self: &Arc<Self>, run: String) {
        if self.is_leaving.load(Ordering::SeqCst) {
            return;
        }
        if run.trim().is_empty() {
            return self.log.warn("dispatchRun called with empty flowRunId — skipping", json!({}));
        }
        let mut at_work = self.at_work.lock().expect("runs at work");
        if at_work.contains(&run) {
            return self.log.info("Run already in flight on this agent — ignoring duplicate dispatch", json!({ "flowRunId": run }));
        }
        let Ok(slot) = Arc::clone(&self.slots).try_acquire_owned() else {
            return self.log.warn("No slots available — discarding (sweeper will retry)", json!({ "flowRunId": run }));
        };
        at_work.insert(run.clone());
        let work = AtWork { dispatcher: Arc::clone(self), run, _slot: slot };
        tokio::spawn(async move {
            let Err(e) = work.dispatcher.work_on(&work.run).await else { return };
            let log = &work.dispatcher.log;
            match e {
                CloudError::Auth { status, .. } => {
                    log.error(
                        "Cloud rejected the session token on a run REST call — draining and exiting; re-register with: kf-worker agent register",
                        json!({ "flowRunId": work.run, "statusCode": status }),
                    );
                    work.dispatcher.rejected.notify_one();
                }
                e => log.error("Run dispatch failed", json!({ "flowRunId": work.run, "err": e.to_string() })),
            }
        });
    }

    async fn work_on(&self, run: &str) -> Result<(), CloudError> {
        match self.cloud.start(run).await? {
            204 => {}
            status @ (409 | 410) => {
                self.log.info("Run already claimed or gone", json!({ "flowRunId": run, "startStatus": status }));
                return Ok(());
            }
            status => {
                self.log.error("Unexpected start status", json!({ "flowRunId": run, "startStatus": status }));
                return Ok(());
            }
        }
        // What the run says and gives is cleaned of its own secrets, and of ours.
        let log = self.log.for_run();
        log.register_secrets(self.settings.own_secrets.iter().map(String::as_str));
        let (abort, _) = watch::channel(false);
        let (abort, stopped) = (Arc::new(abort), Arc::new(Stopped::default()));
        let fetched = self.cloud.snapshot(run).await;
        // Until the report has arrived: to the cloud a run without it is lost.
        let _heartbeat = AbortOnDrop(Some(tokio::spawn(beat(Arc::clone(&self.cloud), run.to_string(), self.settings.heartbeat, Arc::clone(&abort), Arc::clone(&stopped), log.clone()))));
        let mut attempt = None;
        let outcome = match fetched {
            Ok(raw) => match checked_snapshot(raw) {
                Ok(snapshot) => {
                    attempt = snapshot.flow_run.attempt;
                    self.execute(run, snapshot, &log, &abort, &stopped).await
                }
                Err(why) => Err(NotStarted::wrong(why)),
            },
            Err(e) => Err(NotStarted { kind: "engine_error", message: e.to_string(), may_pass: true }),
        };
        stopped.is_over.store(true, Ordering::SeqCst);
        if stopped.is_gone.load(Ordering::SeqCst) {
            log.info("Run reassigned by cloud (heartbeat 410) — skipping terminal POST", json!({ "flowRunId": run }));
            return Ok(());
        }
        let mut report = outcome.unwrap_or_else(|NotStarted { kind, message, may_pass }| {
            let message = log.redact_text(&message);
            log.error("Run execution failed", json!({ "flowRunId": run, "err": message }));
            let is_cancelled = stopped.is_cancelled.load(Ordering::SeqCst);
            Report {
                status: if is_cancelled { "CANCELLED" } else { "FAILED" },
                result: None,
                error: Some(if is_cancelled { cancelled() } else { (kind.to_string(), message) }),
                retryable: (!is_cancelled).then_some(may_pass),
                attempt: None,
            }
        });
        report.attempt = attempt;
        let status = report.status;
        self.cloud.report(run, report).await?;
        log.info("Run completed", json!({ "flowRunId": run, "terminalStatus": status }));
        Ok(())
    }

    async fn execute(&self, run: &str, snapshot: AgentRunSnapshotV1, log: &WorkerLogger, abort: &Arc<watch::Sender<bool>>, stopped: &Stopped) -> Result<Report, NotStarted> {
        let AgentRunSnapshotV1 { flow, flow_run, actor_context: actor, limits } = snapshot;
        let secrets = self.secrets_of(run, &flow.data, flow_run.attempt, flow_run.seed_outputs.as_ref()).await?;
        log.register_secrets(secrets.values().map(String::as_str));
        let (nodes, edges) = graph_of(&flow.data)?;
        let inputs = flow_run.inputs.unwrap_or_default();
        check_value_depth(&inputs, DEFAULT_MAX_DEPTH).map_err(|e| NotStarted::wrong(e.to_string()))?;
        let secret_outputs = secret_outputs_by_step(&nodes);
        let snapshot = RunSnapshot {
            run_id: run.to_string(),
            organization_id: Some(actor.organization_id.clone()),
            nodes,
            edges,
            inputs: inputs.as_object().cloned().unwrap_or_default().into_iter().collect(),
            creds: HashMap::new(),
            seed_outputs: flow_run.seed_outputs.unwrap_or_default().into_iter().collect(),
            seed_source_run_id: flow_run.parent_flow_run_id,
            secrets: secrets.values().cloned().collect(),
            secret_outputs,
        };

        let logs = Arc::new(LogBatcher::start(Arc::clone(&self.cloud), run.to_string(), log.clone()));
        let in_flight: Arc<Mutex<HashSet<String>>> = Arc::default();
        let has_handled_failure = Arc::new(AtomicBool::new(false));
        let live_outputs: Arc<Mutex<BTreeMap<String, BTreeMap<String, RawJson>>>> = Arc::default();
        let effects = EffectScope::root();
        let services = RunServices { cloud: Arc::clone(&self.cloud), run: run.to_string(), attempt: flow_run.attempt, organization_id: actor.organization_id.clone() };
        let credentials = || HidingCredentialResolver { inner: Arc::new(services.clone()), run_log: log.clone() };
        let network = &self.settings.network;
        let timeout = self.time_for(run, flow_run.timeout_seconds);
        let options = EngineOptions {
            on_customer_agent: true,
            allow_insecure_http: network.allow_insecure_http,
            allow_private_ips: network.allow_private_ips,
            extra_ca_cert_der: network.extra_ca.clone(),
            cancel_rx: Some(abort.subscribe()),
            run_timeout_ms: Some(timeout.as_millis() as u64),
            step_timeout_ms: Some(kf_engine::engine::resolve_max_vertex_timeout_ms()),
            schema_validate_timeout_ms: limits.and_then(|limits| limits.schema_validate_timeout_ms).map(|ms| ms.clamp(10, 5000)),
            org_id: Some(actor.organization_id),
            flow_id: flow_run.flow_id.or(flow.flow_id),
            actor_user_id: actor.user_id,
            event_callback: Some(Arc::new({
                let (in_flight, has_handled_failure) = (Arc::clone(&in_flight), Arc::clone(&has_handled_failure));
                move |event: &RunEvent| {
                    note_in_flight(event, &mut in_flight.lock().expect("steps at work"));
                    if event.event_type == "vertex-failed-handled" {
                        has_handled_failure.store(true, Ordering::SeqCst);
                    }
                }
            })),
            vertex_log_callback: Some(Arc::new({
                let (logs, log) = (Arc::clone(&logs), log.clone());
                move |vertex_id: &str, level: &str, message: &str, details: Option<&Value>| {
                    logs.add(LogEntry {
                        vertex_id: vertex_id.to_string(),
                        level: ["debug", "warn", "error"].into_iter().find(|known| *known == level).unwrap_or("info"),
                        message: log.redact_text(message),
                        details: details.map(|details| log.redact_fields(details.clone())),
                    })
                }
            })),
            artifact_store: Some(Arc::new(S3ArtifactStore::new(credentials(), network.allow_insecure_artifact_http, network.allow_private_ips, network.extra_ca.clone()))),
            credential_resolver: Some(Arc::new(credentials())),
            budget_checker: Some(Arc::new(services.clone())),
            secret_values_by_ref_id: secrets,
            secret_inputs_by_component: default_manifest_secret_inputs(),
            memory_budget: Some(default_worker_memory_budget()),
            run_secrets: Some(log.shared_secrets()),
            effect_scope: Some(Arc::clone(&effects)),
            live_outputs: Some(Arc::clone(&live_outputs)),
            ..EngineOptions::default()
        };

        let engine = AbortOnDrop(Some(tokio::spawn(async move { execute_run(&snapshot, &HashMap::new(), &options).await })));
        let (ended, is_late) = run_until_stopped(engine, timeout, self.settings.abort_grace, abort).await;
        let result = match ended {
            Some(Ok(result)) => result,
            why => {
                let why = why.and_then(Result::err).map_or_else(|| "the run was stopped".to_string(), |e| e.to_string());
                let at_work = std::mem::take(&mut *in_flight.lock().expect("steps at work"));
                cut_off_result("FAILED", why, at_work, &effects, &live_outputs)
            }
        };
        let mut report = self.report_of(run, &result, is_late, stopped, log).await;
        // The engine gives a cancelled run also when only its time was over.
        if report.retryable == Some(true) {
            let written = if has_handled_failure.load(Ordering::SeqCst) { &result.changing_steps } else { &result.unsafe_steps };
            if !written.is_empty() {
                log.info("No repeat of this run: it would repeat steps that may have written already", json!({ "flowRunId": run, "vertexIds": written }));
                report.retryable = Some(false);
            }
        }
        logs.finish().await;
        Ok(report)
    }

    /// The stored secrets that the steps of a flow use, by their id. Before that: whether this agent knows all its steps.
    async fn secrets_of(&self, run: &str, flow: &Value, attempt: Option<u64>, seeds: Option<&BTreeMap<String, Value>>) -> Result<HashMap<String, String>, NotStarted> {
        let (nodes, _) = graph_of(flow)?;
        let seeds = seeds.map(|seeds| Value::Object(seeds.clone().into_iter().collect::<Map<_, _>>()));
        if let Some((node, saved, live)) = unfit_step(&nodes, &reused_steps(seeds.as_ref())) {
            let (step, component) = (&node.id, &node.component_id);
            return Err(NotStarted {
                kind: if saved > live { "engine_error" } else { "OutdatedVertexError" },
                message: match saved > live {
                    true => format!("Step {step} (component {component}) was saved with version {saved}, but version {live} is the newest one here. Update the On-Prem Agent."),
                    false => format!("Step {step} (component {component}) was saved with version {saved}, and now has version {live}. Open the flow in the editor, update its steps and save it."),
                },
                may_pass: false,
            });
        }
        let wanted = secret_inputs_of(flow, &default_manifest_secret_inputs(), None);
        let secrets = match attempt {
            Some(attempt) if !wanted.is_empty() => self.cloud.secrets(run, attempt).await.map_err(no_secrets)?,
            _ => HashMap::new(),
        };
        // The step would take the id of the secret for its value.
        match wanted.iter().find(|one| !secrets.contains_key(&one.secret_ref_id)) {
            Some(SecretBinding { node_id, input_name, .. }) => Err(NotStarted::no_secret(
                format!("The On-Prem Agent did not get the stored secret for \"{input_name}\" of step {node_id}, so the run was not started. Run this flow without an agent."),
                false,
            )),
            None => Ok(secrets),
        }
    }

    /// The time that the flow has, and at most what this agent allows.
    fn time_for(&self, run: &str, asked: Option<i64>) -> Duration {
        let most = self.settings.max_run_timeout_s;
        let asked = asked.unwrap_or(0);
        // The cloud sends 0 for a flow without a limit of its own.
        let applied = if asked > 0 { (asked as u64).min(most) } else { most };
        if asked != 0 && asked != applied as i64 {
            self.log.warn(
                "Snapshot run timeout out of range — clamped to the agent maximum",
                json!({ "flowRunId": run, "requestedTimeoutSeconds": asked, "appliedTimeoutSeconds": applied }),
            );
        }
        Duration::from_secs(applied)
    }

    async fn report_of(&self, run: &str, result: &RunResult, is_late: bool, stopped: &Stopped, log: &WorkerLogger) -> Report {
        let artifacts = self.artifact_ids(run, result, log).await;
        let is_cancelled = stopped.is_cancelled.load(Ordering::SeqCst);
        let (status, error, retryable) = match result.status.as_str() {
            "SUCCEEDED" => ("SUCCEEDED", None, None),
            _ if is_cancelled => ("CANCELLED", Some(cancelled()), None),
            "CANCELLED" | "TIMED_OUT" => ("TIMED_OUT", Some(("timeout".to_string(), "Run exceeded timeout".to_string())), Some(true)),
            _ if is_late => ("TIMED_OUT", Some(("timeout".to_string(), "Run exceeded timeout".to_string())), Some(true)),
            _ => {
                let error = match result.failures.iter().find(|failure| !failure.handled) {
                    // Of the flow as a whole.
                    Some(f) if f.vertex_id.is_empty() => (f.error_type.clone(), f.message.clone()),
                    Some(f) => (f.error_type.clone(), format!("{} (vertexId={}, componentType={})", f.message, f.vertex_id, f.component_type)),
                    None => ("engine_error".to_string(), result.error.clone().unwrap_or_else(|| "Graph execution failed".to_string())),
                };
                ("FAILED", Some((error.0, log.redact_text(&error.1))), Some(result.failures.iter().any(|failure| !failure.handled && failure.retryable)))
            }
        };
        let outputs = outputs_for_svc(&result.outputs, &artifacts, log);
        let unsafe_steps = &result.unsafe_steps;
        let result = build_final_run_result(outputs, result.halt_vertex_id.as_deref(), status == "SUCCEEDED", &result.failures, &result.reduced_outputs, &result.masked_seeds, unsafe_steps, log);
        Report { status, result: Some(result), error, retryable, attempt: None }
    }

    /// Tells the cloud about the files of the run. They are in the customer's storage already, so a failure loses only the list.
    async fn artifact_ids(&self, run: &str, result: &RunResult, log: &WorkerLogger) -> HashMap<String, String> {
        let records: Vec<ArtifactRecordEntry> = result.recorded_artifacts.iter().map(ArtifactRecordEntry::from).collect();
        if records.is_empty() {
            return HashMap::new();
        }
        let count = records.len();
        match self.cloud.post_artifacts(run, &records).await {
            Ok(ids) => {
                log.info("Artifacts persisted", json!({ "flowRunId": run, "count": count }));
                ids.into_iter().map(|id| (id.placeholder_id, id.run_artifact_id)).collect()
            }
            Err(e) => {
                let fields = json!({ "flowRunId": run, "count": count, "err": e.to_string() });
                log.warn("artifact metadata POST failed (best-effort, dropping — agent has no local fallback queue)", fields);
                HashMap::new()
            }
        }
    }
}

fn graph_of(flow: &Value) -> Result<(Vec<SnapshotNode>, Vec<SnapshotEdge>), NotStarted> {
    let graph = check_value_depth(flow, DEFAULT_MAX_DEPTH).map_err(|e| e.to_string()).and_then(|()| parse_nodes_and_edges(flow));
    graph.map_err(|why| NotStarted::wrong(format!("The flow of this run cannot be read ({why}). Open it in the editor and save it again.")))
}

fn cancelled() -> (String, String) {
    ("cancelled".to_string(), "Run cancelled".to_string())
}

/// Without names, which the cloud has. Where it has ended the run already, its own message stays.
fn no_secrets(e: SecretsError) -> NotStarted {
    let (code, may_pass) = match e {
        SecretsError::Refused { code, may_pass } => (code, may_pass),
        SecretsError::Cloud(e) => return NotStarted::wrong(e.to_string()),
    };
    let message = match code.as_deref() {
        Some("AGENT_SECRETS_OFF") => "This flow uses saved secrets, and this organization does not send them to On-Prem Agents.",
        Some("AGENT_NOT_ENROLLED") => "This flow uses saved secrets. Update this On-Prem Agent and enrol it again.",
        Some("BAD_SIGNATURE") => "The cloud does not know the key of this On-Prem Agent. Enrol it again.",
        Some("VAULT_LOCKED") => "The vault is locked. An administrator must unlock it before this flow can run.",
        Some("SECRET_NOT_ALLOWED") => "A secret of this flow is not allowed on On-Prem Agents. Ask someone who manages secrets.",
        Some("SECRET_UNAVAILABLE") => "A step uses a secret that was deleted or turned off.",
        Some("TRY_AGAIN") => "Secrets could not be read. Try again shortly.",
        _ => "The On-Prem Agent did not get the stored secrets of this flow, so the run was not started.",
    };
    NotStarted::no_secret(message, may_pass)
}

/// Says that the run is alive, and hears whether it is still wanted. A cloud that is away for a while does not stop a run.
async fn beat(cloud: Arc<CloudClient>, run: String, every: Duration, abort: Arc<watch::Sender<bool>>, stopped: Arc<Stopped>, log: WorkerLogger) {
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        match cloud.heartbeat(&run).await {
            Err(CloudError::RunGone) => {
                stopped.is_gone.store(true, Ordering::SeqCst);
                let _ = abort.send(true);
                return;
            }
            Ok(true) if !stopped.is_over.load(Ordering::SeqCst) && !stopped.is_cancelled.swap(true, Ordering::SeqCst) => {
                log.info("Cancel requested by the user, stopping the run", json!({ "flowRunId": run }));
                let _ = abort.send(true);
            }
            _ => {}
        }
    }
}
