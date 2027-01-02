use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum RunSourceError {
    #[error("worker not registered (KF002): {0}")]
    NotRegistered(String),
    #[error("transient database/source unavailable: {0}")]
    TransientAway(String),
    #[error("unreadable database answer: {0}")]
    UnreadableAnswer(String),
    #[error("run source error: {0}")]
    Other(String),
}

impl RunSourceError {
    pub fn is_transient_away(&self) -> bool {
        matches!(self, Self::TransientAway(_))
    }

    pub fn is_claim_ambiguous(&self) -> bool {
        matches!(self, Self::TransientAway(_) | Self::UnreadableAnswer(_))
    }

    pub fn is_not_registered(&self) -> bool {
        matches!(self, Self::NotRegistered(_))
    }
}

/// Claim payload returned by `runner_v1.claim_next_run` and `runner_v1.claimed_run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimedRun {
    pub flow_run_id: String,
    #[serde(default)]
    pub organization_id: String,
    #[serde(default)]
    pub flow_id: String,
    #[serde(alias = "priorityTier")]
    pub tier: String,
    #[serde(default)]
    pub attempt: u32,
    pub enqueue_nonce: String,
    #[serde(default)]
    pub started_at: Option<String>,
}

fn default_inputs_obj() -> Value {
    Value::Object(serde_json::Map::new())
}

fn default_attempt() -> u32 {
    1
}

/// S2 prepared graph returned by `runner_v1.get_run_for_execution` (`null` when no upgrade needed).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedGraphPayload {
    pub graph: Value,
    #[serde(default)]
    pub steps: Vec<Value>,
}

/// Run record returned by `runner_v1.get_run_for_execution`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowRunRecord {
    pub flow_run_id: String,
    pub organization_id: String,
    pub flow_id: String,
    #[serde(default)]
    pub flow_name: Option<String>,
    pub status: String,
    #[serde(default = "default_attempt")]
    pub attempt: u32,
    #[serde(default)]
    pub max_retries: u32,
    #[serde(default)]
    pub auto_retry: bool,
    #[serde(default = "default_inputs_obj")]
    pub inputs: Value,
    pub flow_snapshot: Value,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub actor_user_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub principal_id: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub target_vertex_id: Option<String>,
    #[serde(default)]
    pub seed_outputs: Option<Value>,
    #[serde(default)]
    pub parent_flow_run_id: Option<String>,
    #[serde(default)]
    pub enqueue_nonce: String,
    #[serde(default)]
    pub execution_target_agent_id: Option<String>,
    #[serde(default)]
    pub organization_is_active: Option<bool>,
    /// Optional S2 prepared-graph step upgrade verdicts (`null` when no upgrade needed).
    #[serde(default)]
    pub prepared_steps: Option<Value>,
    /// S2 prepared graph (`{ graph, steps }` or `null` when the saved graph needs no upgrade).
    #[serde(default)]
    pub prepared_graph: Option<PreparedGraphPayload>,
    /// S2 timestamp set when cancellation was requested (`null` otherwise).
    #[serde(default)]
    pub cancel_requested_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretRefRecord {
    pub secret_ref_id: String,
    pub organization_id: String,
    pub vault_path: String,
    pub is_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalOutcome {
    pub flow_run_id: String,
    pub enqueue_nonce: String,
    pub status: String,
    pub finished_at: String,
    pub result: Option<Value>,
    pub error: Option<TerminalErrorBody>,
    pub kept_compute_ms: u64,
    #[serde(default)]
    pub ended_ms_ago: u64,
}

/// JSONB payload returned by `runner_v1.finish_run` when the write succeeded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishRunResult {
    pub organization_id: String,
    pub flow_id: String,
    pub finished_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalErrorBody {
    #[serde(rename = "type")]
    pub error_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<Option<String>>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_message: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl TerminalErrorBody {
    pub fn simple(error_type: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error_type: error_type.into(),
            code: None,
            message: message.into(),
            retryable: None,
            user_message: None,
            details: None,
        }
    }

    /// Exact field-by-field match of Node `buildTerminalRunError` (`handler.ts`).
    pub fn from_vertex_failure(
        error_type: impl Into<String>,
        code: Option<String>,
        message: impl Into<String>,
        retryable: bool,
        user_message: Option<String>,
        vertex_id: impl Into<String>,
        component_type: impl Into<String>,
    ) -> Self {
        let code_val = code.filter(|s| !s.is_empty());
        Self {
            error_type: error_type.into(),
            code: Some(code_val),
            message: message.into(),
            retryable: Some(retryable),
            user_message: Some(user_message),
            details: Some(serde_json::json!({
                "vertexId": vertex_id.into(),
                "componentType": component_type.into(),
            })),
        }
    }
}

/// Abstract source of runs for `kf-worker`, matching the 15 `kf_runner` functions in
/// `svc` migration `1781570000000-CreateRunnerV1Functions.ts` (S1 / D2).
/// Zero BullMQ, zero sweeper, zero reaper, and zero direct table SQL.
#[async_trait]
pub trait RunSource: Send + Sync {
    async fn require_functions(&self) -> Result<(), RunSourceError> {
        Ok(())
    }

    async fn register_worker(
        &self,
        worker_id: &str,
        tiers: &[String],
        steps: &[String],
        runner_version: Option<&str>,
        runner_instance_id: Option<&str>,
    ) -> Result<(), RunSourceError>;

    async fn beat_worker(&self, worker_id: &str) -> Result<bool, RunSourceError>;

    /// Claims the next startable run using a caller-minted `nonce`.
    /// Returns `Err(RunSourceError::NotRegistered)` on SQLSTATE `KF002`.
    async fn claim_next_run(
        &self,
        worker_id: &str,
        runner_version: &str,
        runner_instance_id: &str,
        nonce: &str,
    ) -> Result<Option<ClaimedRun>, RunSourceError>;

    /// Recovers a claim whose response was lost over the network.
    async fn claimed_run(
        &self,
        worker_id: &str,
        nonce: &str,
    ) -> Result<Option<ClaimedRun>, RunSourceError>;

    async fn load_run(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<Option<FlowRunRecord>, RunSourceError>;

    async fn get_secret_refs(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        ref_ids: &[String],
    ) -> Result<Vec<SecretRefRecord>, RunSourceError>;

    async fn get_platform_setting(&self, key: &str) -> Result<Option<String>, RunSourceError>;

    async fn times_lost(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<u32, RunSourceError>;

    async fn record_first_write(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        harmless: bool,
    ) -> Result<bool, RunSourceError>;

    /// Records stop marker on a batch of `(flow_run_id, enqueue_nonce)` pairs.
    async fn record_stop(&self, attempts: &[(String, String)]) -> Result<u64, RunSourceError>;

    async fn heartbeat(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<bool, RunSourceError>;

    async fn persist_vertex_config_hashes(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        hashes: &BTreeMap<String, String>,
    ) -> Result<bool, RunSourceError>;

    async fn finish_run(
        &self,
        outcome: TerminalOutcome,
    ) -> Result<Option<FinishRunResult>, RunSourceError>;

    /// Schedules next attempt after `retry_after_ms`. Returns the new attempt number (NO nonce).
    async fn reset_for_retry(
        &self,
        flow_run_id: &str,
        expected_nonce: &str,
        seed_outputs: Option<Value>,
        retry_after_ms: u64,
        kept_compute_ms: u64,
    ) -> Result<Option<u32>, RunSourceError>;

    /// Gives back an unwritten (or harmless-write) run to `QUEUED` (NO nonce returned).
    async fn give_back_run(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        as_new_attempt: bool,
    ) -> Result<bool, RunSourceError>;
}

#[derive(Debug, Clone)]
pub struct InMemoryRunState {
    pub record: FlowRunRecord,
    pub tier: String,
    pub worker_id: Option<String>,
    pub unwritten_nonce: Option<String>,
    pub stop_reason: Option<String>,
    pub last_outcome: Option<TerminalOutcome>,
    pub vertex_config_hashes: BTreeMap<String, String>,
    pub retry_after_ms: Option<u64>,
    pub kept_compute_ms: u64,
    pub given_back: u32,
    pub heartbeats: u32,
}

#[derive(Debug, Clone)]
struct RegisteredWorker {
    tiers: Vec<String>,
    _steps: HashSet<String>,
    _runner_version: Option<String>,
    _runner_instance_id: Option<String>,
}

#[derive(Default)]
struct InMemoryInner {
    workers: HashMap<String, RegisteredWorker>,
    require_registration: bool,
    runs: HashMap<String, InMemoryRunState>,
    queue: VecDeque<(String, String)>, // (flow_run_id, tier)
    secret_refs: HashMap<String, SecretRefRecord>,
    platform_settings: HashMap<String, String>,
    fail_finish_remaining: u32,
    fail_heartbeat_as_lost: bool,
    fail_first_write_as_lost: bool,
}

/// Thread-safe in-memory `RunSource` implementation for tests.
#[derive(Clone, Default)]
pub struct InMemoryRunSource {
    inner: Arc<Mutex<InMemoryInner>>,
}

impl InMemoryRunSource {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn require_registration(&self, require: bool) {
        self.inner
            .lock()
            .expect("in-memory run source lock")
            .require_registration = require;
    }

    pub fn enqueue(&self, record: FlowRunRecord, tier: impl Into<String>) {
        let tier = tier.into().to_ascii_uppercase();
        let id = record.flow_run_id.clone();
        let mut guard = self.inner.lock().expect("in-memory run source lock");
        guard.runs.insert(
            id.clone(),
            InMemoryRunState {
                record,
                tier: tier.clone(),
                worker_id: None,
                unwritten_nonce: None,
                stop_reason: None,
                last_outcome: None,
                vertex_config_hashes: BTreeMap::new(),
                retry_after_ms: None,
                kept_compute_ms: 0,
                given_back: 0,
                heartbeats: 0,
            },
        );
        guard.queue.push_back((id, tier));
    }

    pub fn insert_secret_ref(&self, rec: SecretRefRecord) {
        self.inner
            .lock()
            .expect("in-memory run source lock")
            .secret_refs
            .insert(rec.secret_ref_id.clone(), rec);
    }

    pub fn set_platform_setting(&self, key: impl Into<String>, value: impl Into<String>) {
        self.inner
            .lock()
            .expect("in-memory run source lock")
            .platform_settings
            .insert(key.into(), value.into());
    }

    pub fn inject_transient_finish_failures(&self, count: u32) {
        self.inner
            .lock()
            .expect("in-memory run source lock")
            .fail_finish_remaining = count;
    }

    pub fn request_cancel(&self, flow_run_id: &str) {
        if let Some(st) = self
            .inner
            .lock()
            .expect("in-memory run source lock")
            .runs
            .get_mut(flow_run_id)
        {
            st.record.cancel_requested_at = Some(
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            );
        }
    }

    pub fn set_heartbeat_lost(&self, lost: bool) {
        self.inner
            .lock()
            .expect("in-memory run source lock")
            .fail_heartbeat_as_lost = lost;
    }

    pub fn set_first_write_lost(&self, lost: bool) {
        self.inner
            .lock()
            .expect("in-memory run source lock")
            .fail_first_write_as_lost = lost;
    }

    /// Rotate a run's nonce externally to simulate reaper takeover.
    pub fn simulate_takeover(&self, flow_run_id: &str, new_nonce: impl Into<String>) {
        if let Some(st) = self
            .inner
            .lock()
            .expect("in-memory run source lock")
            .runs
            .get_mut(flow_run_id)
        {
            st.record.enqueue_nonce = new_nonce.into();
            st.worker_id = Some("other-worker:999".to_string());
        }
    }

    pub fn get_state(&self, flow_run_id: &str) -> Option<InMemoryRunState> {
        self.inner
            .lock()
            .expect("in-memory run source lock")
            .runs
            .get(flow_run_id)
            .cloned()
    }

    /// Test convenience helper matching pre-S1 single-call claim shape.
    pub async fn claim(
        &self,
        worker_id: &str,
        runner_version: &str,
        runner_instance_id: &str,
        tiers: &[String],
    ) -> Result<Option<ClaimedRun>, RunSourceError> {
        if !tiers.is_empty() {
            let mut g = self.inner.lock().expect("in-memory run source lock");
            g.workers
                .entry(worker_id.to_string())
                .and_modify(|w| w.tiers = tiers.to_vec())
                .or_insert_with(|| RegisteredWorker {
                    tiers: tiers.to_vec(),
                    _steps: HashSet::new(),
                    _runner_version: None,
                    _runner_instance_id: None,
                });
        }
        let nonce = Uuid::new_v4().to_string();
        self.claim_next_run(worker_id, runner_version, runner_instance_id, &nonce)
            .await
    }
}

#[async_trait]
impl RunSource for InMemoryRunSource {
    async fn register_worker(
        &self,
        worker_id: &str,
        tiers: &[String],
        steps: &[String],
        runner_version: Option<&str>,
        runner_instance_id: Option<&str>,
    ) -> Result<(), RunSourceError> {
        if worker_id.is_empty() || tiers.is_empty() || steps.is_empty() {
            return Err(RunSourceError::Other(
                "A worker needs an id, a tier and a step.".to_string(),
            ));
        }
        let mut guard = self.inner.lock().expect("in-memory run source lock");
        guard.workers.insert(
            worker_id.to_string(),
            RegisteredWorker {
                tiers: tiers.iter().map(|t| t.to_ascii_uppercase()).collect(),
                _steps: steps.iter().cloned().collect(),
                _runner_version: runner_version.map(str::to_owned),
                _runner_instance_id: runner_instance_id.map(str::to_owned),
            },
        );
        Ok(())
    }

    async fn beat_worker(&self, worker_id: &str) -> Result<bool, RunSourceError> {
        let guard = self.inner.lock().expect("in-memory run source lock");
        Ok(guard.workers.contains_key(worker_id))
    }

    async fn claim_next_run(
        &self,
        worker_id: &str,
        _runner_version: &str,
        _runner_instance_id: &str,
        nonce: &str,
    ) -> Result<Option<ClaimedRun>, RunSourceError> {
        let mut guard = self.inner.lock().expect("in-memory run source lock");
        let tiers: Vec<String> = match guard.workers.get(worker_id) {
            Some(w) => w.tiers.clone(),
            None if guard.require_registration => {
                return Err(RunSourceError::NotRegistered(format!(
                    "The worker {worker_id} is not registered."
                )));
            }
            None => Vec::new(),
        };
        let pos = guard.queue.iter().position(|(id, tier)| {
            let tier_ok = tiers.is_empty() || tiers.iter().any(|t| t.eq_ignore_ascii_case(tier));
            tier_ok && guard.runs.get(id).is_some_and(|st| st.record.status == "QUEUED")
        });
        let Some(idx) = pos else {
            return Ok(None);
        };
        let (id, tier) = guard.queue.remove(idx).expect("checked index");
        let st = guard.runs.get_mut(&id).expect("run exists");
        st.record.status = "RUNNING".to_string();
        st.record.enqueue_nonce = nonce.to_string();
        st.worker_id = Some(worker_id.to_string());
        st.unwritten_nonce = Some(nonce.to_string());
        Ok(Some(ClaimedRun {
            flow_run_id: id,
            organization_id: st.record.organization_id.clone(),
            flow_id: st.record.flow_id.clone(),
            tier,
            attempt: st.record.attempt,
            enqueue_nonce: nonce.to_string(),
            started_at: Some(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
        }))
    }

    async fn claimed_run(
        &self,
        worker_id: &str,
        nonce: &str,
    ) -> Result<Option<ClaimedRun>, RunSourceError> {
        let guard = self.inner.lock().expect("in-memory run source lock");
        Ok(guard.runs.values().find(|st| {
            st.record.status == "RUNNING"
                && st.record.execution_target_agent_id.is_none()
                && st.worker_id.as_deref() == Some(worker_id)
                && st.record.enqueue_nonce == nonce
        }).map(|st| ClaimedRun {
            flow_run_id: st.record.flow_run_id.clone(),
            organization_id: st.record.organization_id.clone(),
            flow_id: st.record.flow_id.clone(),
            tier: st.tier.clone(),
            attempt: st.record.attempt,
            enqueue_nonce: st.record.enqueue_nonce.clone(),
            started_at: None,
        }))
    }

    async fn load_run(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<Option<FlowRunRecord>, RunSourceError> {
        let guard = self.inner.lock().expect("in-memory run source lock");
        let Some(st) = guard.runs.get(flow_run_id) else {
            return Ok(None);
        };
        if st.record.enqueue_nonce != enqueue_nonce {
            return Ok(None);
        }
        Ok(Some(st.record.clone()))
    }

    async fn get_secret_refs(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        ref_ids: &[String],
    ) -> Result<Vec<SecretRefRecord>, RunSourceError> {
        let guard = self.inner.lock().expect("in-memory run source lock");
        let Some(st) = guard.runs.get(flow_run_id) else {
            return Ok(Vec::new());
        };
        if st.record.enqueue_nonce != enqueue_nonce {
            return Ok(Vec::new());
        }
        let org = &st.record.organization_id;
        Ok(ref_ids
            .iter()
            .filter_map(|id| guard.secret_refs.get(id))
            .filter(|r| &r.organization_id == org)
            .cloned()
            .collect())
    }

    async fn get_platform_setting(&self, key: &str) -> Result<Option<String>, RunSourceError> {
        Ok(self
            .inner
            .lock()
            .expect("in-memory run source lock")
            .platform_settings
            .get(key)
            .cloned())
    }

    async fn times_lost(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<u32, RunSourceError> {
        let guard = self.inner.lock().expect("in-memory run source lock");
        let Some(st) = guard.runs.get(flow_run_id) else {
            return Ok(0);
        };
        if st.record.status != "RUNNING" || st.record.enqueue_nonce != enqueue_nonce {
            return Ok(0);
        }
        Ok(st.given_back)
    }

    async fn record_first_write(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        harmless: bool,
    ) -> Result<bool, RunSourceError> {
        let mut guard = self.inner.lock().expect("in-memory run source lock");
        if guard.fail_first_write_as_lost {
            return Ok(false);
        }
        let Some(st) = guard.runs.get_mut(flow_run_id) else {
            return Ok(false);
        };
        if st.record.status == "RUNNING" && st.record.enqueue_nonce == enqueue_nonce {
            if !harmless {
                st.unwritten_nonce = None;
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn record_stop(&self, attempts: &[(String, String)]) -> Result<u64, RunSourceError> {
        if attempts.is_empty() {
            return Ok(0);
        }
        let mut guard = self.inner.lock().expect("in-memory run source lock");
        let mut count = 0u64;
        for (flow_run_id, enqueue_nonce) in attempts {
            if let Some(st) = guard.runs.get_mut(flow_run_id) {
                if st.record.status == "RUNNING" && st.record.enqueue_nonce == *enqueue_nonce {
                    st.stop_reason = Some("worker_shutdown".to_string());
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    async fn heartbeat(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<bool, RunSourceError> {
        let mut guard = self.inner.lock().expect("in-memory run source lock");
        if guard.fail_heartbeat_as_lost {
            return Ok(false);
        }
        let Some(st) = guard.runs.get_mut(flow_run_id) else {
            return Ok(false);
        };
        if st.record.status == "RUNNING" && st.record.enqueue_nonce == enqueue_nonce {
            st.heartbeats += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn persist_vertex_config_hashes(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        hashes: &BTreeMap<String, String>,
    ) -> Result<bool, RunSourceError> {
        let mut guard = self.inner.lock().expect("in-memory run source lock");
        if let Some(st) = guard.runs.get_mut(flow_run_id) {
            if st.record.status == "RUNNING" && st.record.enqueue_nonce == enqueue_nonce {
                st.vertex_config_hashes = hashes.clone();
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn finish_run(
        &self,
        outcome: TerminalOutcome,
    ) -> Result<Option<FinishRunResult>, RunSourceError> {
        let mut guard = self.inner.lock().expect("in-memory run source lock");
        if guard.fail_finish_remaining > 0 {
            guard.fail_finish_remaining -= 1;
            return Err(RunSourceError::TransientAway(
                "Connection terminated unexpectedly".to_string(),
            ));
        }
        let Some(st) = guard.runs.get_mut(&outcome.flow_run_id) else {
            return Ok(None);
        };
        if st.record.status != "RUNNING" || st.record.enqueue_nonce != outcome.enqueue_nonce {
            return Ok(None);
        }
        let res = FinishRunResult {
            organization_id: st.record.organization_id.clone(),
            flow_id: st.record.flow_id.clone(),
            finished_at: outcome.finished_at.clone(),
        };
        st.record.status = outcome.status.clone();
        st.kept_compute_ms = st.kept_compute_ms.saturating_add(outcome.kept_compute_ms);
        st.last_outcome = Some(outcome);
        Ok(Some(res))
    }

    async fn reset_for_retry(
        &self,
        flow_run_id: &str,
        expected_nonce: &str,
        seed_outputs: Option<Value>,
        retry_after_ms: u64,
        kept_compute_ms: u64,
    ) -> Result<Option<u32>, RunSourceError> {
        let mut guard = self.inner.lock().expect("in-memory run source lock");
        let (attempt, tier) = {
            let Some(st) = guard.runs.get_mut(flow_run_id) else {
                return Ok(None);
            };
            if st.record.status != "RUNNING"
                || st.record.enqueue_nonce != expected_nonce
                || st.record.cancel_requested_at.is_some()
            {
                return Ok(None);
            }
            st.record.status = "QUEUED".to_string();
            st.record.attempt = st.record.attempt.saturating_add(1);
            st.record.enqueue_nonce = Uuid::new_v4().to_string();
            if seed_outputs.is_some() {
                st.record.seed_outputs = seed_outputs;
            }
            st.retry_after_ms = Some(retry_after_ms);
            st.kept_compute_ms = st.kept_compute_ms.saturating_add(kept_compute_ms);
            st.worker_id = None;
            st.unwritten_nonce = None;
            (st.record.attempt, st.tier.clone())
        };
        guard.queue.push_back((flow_run_id.to_string(), tier));
        Ok(Some(attempt))
    }

    async fn give_back_run(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        as_new_attempt: bool,
    ) -> Result<bool, RunSourceError> {
        let mut guard = self.inner.lock().expect("in-memory run source lock");
        let Some(st) = guard.runs.get_mut(flow_run_id) else {
            return Ok(false);
        };
        if st.record.status != "RUNNING"
            || st.record.enqueue_nonce != enqueue_nonce
            || st.record.cancel_requested_at.is_some()
        {
            return Ok(false);
        }
        // Only runs that have not performed an unsafe write may go back to QUEUED.
        if st.unwritten_nonce.as_deref() != Some(enqueue_nonce) {
            return Ok(false);
        }
        st.record.status = "QUEUED".to_string();
        if as_new_attempt {
            st.record.attempt = st.record.attempt.saturating_add(1);
        }
        st.record.enqueue_nonce = Uuid::new_v4().to_string();
        st.worker_id = None;
        st.given_back += 1;
        let tier = st.tier.clone();
        guard.queue.push_back((flow_run_id.to_string(), tier));
        Ok(true)
    }
}
