//! The reaper (`reaper-cli.ts`, `reaper.ts`): repeats or ends the runs of lost workers, reports runs that no living worker can
//! start, and delivers the ends that svc has not heard of. Nothing else does this. It runs by itself (`kf-worker reaper`) or
//! inside a worker (`--with-reaper`), and is the same both times.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tokio_postgres::types::Type;
use uuid::Uuid;

use crate::config::{ReaperSettings, WorkerConfig};
use crate::fallback::{drain_terminal_fallback_once, FallbackBackoffMap, HttpRunTerminalNotifier, TERMINAL_FLUSH_MS};
use crate::lifecycle::RunningAttempts;
use crate::logging::{worker_stable_id, WorkerLogger};
use crate::metrics::WorkerMetrics;
use crate::pg_run_source::{PgPool, PgPoolOptions};
use crate::redis_runtime::{wake_workers, ProcessHeartbeatHandle, RedisHandle};
use crate::retry::should_auto_retry;
use crate::run_source::RunSourceError;
use crate::svc_client::{SvcInternalClient, TerminalEventBody};

/// The functions of `runner_v1` that the role `kf_reaper` may call.
pub const KF_REAPER_FUNCTIONS: &[&str] =
    &["find_stale_running", "revalidate_and_fail", "revalidate_and_retry", "count_waiting_by_tier", "find_unserviceable_runs"];

/// A worker gives a sign of life every 10 s. svc goes by the same number.
const WORKER_STALE_AFTER_S: i32 = 30;
/// Inside a worker: one connection for each of the two loops.
const CONNECTIONS_IN_A_WORKER: usize = 2;
/// After a long outage 500 runs can end in one pass.
const NOTICES_AT_ONCE: usize = 8;
const LONGEST_WAIT_FOR_A_CLAIM: Duration = Duration::from_secs(5);
/// How long the end of the process waits for the answer of the database. A run ended meanwhile would end without a notice.
const LAST_ANSWER: Duration = Duration::from_secs(5);
/// As often as the metrics are sent.
const MEASURE_EVERY: Duration = Duration::from_secs(60);
const TIERS: [&str; 3] = ["HIGH", "DEFAULT", "LOW"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Waiting,
    Working,
    Stopping,
}

/// A reaper on a thread of its own, so a busy worker can't hold it up, and it can't hold up the worker. Dropping this stops it.
pub struct Reaper {
    phase: watch::Sender<Phase>,
    ended: oneshot::Receiver<()>,
    log: WorkerLogger,
}

impl Reaper {
    /// Returns when the database has confirmed its rights. It does nothing before `begin`. `own`: the runs of the worker in this process.
    pub async fn start(config: &WorkerConfig, log: WorkerLogger, metrics: WorkerMetrics, own: Option<RunningAttempts>) -> Result<Self, String> {
        log.info("reaper_starting", json!({ "intervalS": config.reaper.interval_s, "staleAfterS": config.reaper.stale_after_s }));
        let (phase, phase_rx) = watch::channel(Phase::Waiting);
        let duties = Duties::new(config, log.clone(), metrics, own, phase_rx.clone())?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
        let (checked_tx, checked) = oneshot::channel();
        let (ended_tx, ended) = oneshot::channel();
        std::thread::Builder::new()
            .name("reaper".to_string())
            .spawn(move || {
                runtime.block_on(async {
                    let rights = duties.db.require_functions("kf_reaper", KF_REAPER_FUNCTIONS).await;
                    let may_work = rights.is_ok();
                    let _ = checked_tx.send(rights);
                    if may_work {
                        duties.work(phase_rx).await;
                    }
                });
                // Not waiting for a name that is still being looked up.
                runtime.shutdown_background();
                let _ = ended_tx.send(());
            })
            .map_err(|e| e.to_string())?;
        checked.await.map_err(|_| "the reaper ended at its start".to_string())?.map_err(|e| match e {
            // A plain sentence for the operator.
            RunSourceError::Other(text) => text,
            other => other.to_string(),
        })?;
        Ok(Self { phase, ended, log })
    }

    pub fn begin(&self) {
        let _ = self.phase.send(Phase::Working);
    }

    /// Whether it ended within `limit`. What it has not delivered by then is saved on the disk.
    pub async fn stop(self, limit: Duration) -> bool {
        let _ = self.phase.send(Phase::Stopping);
        let in_time = tokio::time::timeout(limit, self.ended).await.is_ok();
        if !in_time {
            self.log.warn("reaper_stop_timed_out", json!({ "limitMs": limit.as_millis() as u64 }));
        }
        in_time
    }
}

/// Also when the `Reaper` is gone.
async fn stopped(phase: &mut watch::Receiver<Phase>) {
    let _ = phase.wait_for(|now| *now == Phase::Stopping).await;
}

/// Runs `pass` at once, and again `every` after it has ended, so that two never overlap. An error or a panic ends only that pass.
async fn repeat<F, Fut>(every: Duration, mut phase: watch::Receiver<Phase>, log: WorkerLogger, failed: &'static str, pass: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<(), String>> + Send + 'static,
{
    loop {
        if let Err(err) = tokio::spawn(pass()).await.unwrap_or_else(|panic| Err(panic.to_string())) {
            log.error(failed, json!({ "err": err }));
        }
        tokio::select! {
            _ = tokio::time::sleep(every) => {}
            _ = stopped(&mut phase) => return,
        }
    }
}

struct LostRun {
    flow_run_id: Uuid,
    tier: String,
    attempt: i32,
    max_retries: i32,
    auto_retry: bool,
}

struct UnserviceableRun {
    flow_run_id: Uuid,
    tier: String,
    /// None: svc wrote no steps to the run.
    missing_steps: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EndedRun {
    organization_id: String,
    flow_id: String,
    flow_name: Option<String>,
    finished_at: String,
    error: Value,
}

/// Where the ends of runs are reported to.
struct Notices {
    notifier: HttpRunTerminalNotifier,
    svc: SvcInternalClient,
    under_way: Mutex<JoinSet<()>>,
}

struct Duties {
    settings: ReaperSettings,
    log: WorkerLogger,
    metrics: WorkerMetrics,
    db: PgPool,
    redis: RedisHandle,
    health_redis: RedisHandle,
    notices: Option<Notices>,
    /// None in a worker, which empties the same folder itself.
    outbox: Option<(PathBuf, FallbackBackoffMap, Duration)>,
    own: Option<RunningAttempts>,
    phase: watch::Receiver<Phase>,
}

impl Duties {
    fn new(config: &WorkerConfig, log: WorkerLogger, metrics: WorkerMetrics, own: Option<RunningAttempts>, phase: watch::Receiver<Phase>) -> Result<Arc<Self>, String> {
        let url = config.database_url.as_deref().ok_or("DATABASE_URL is required to start the reaper")?;
        let mut pool = PgPoolOptions::from_worker_config(config);
        if own.is_some() {
            pool.pool_size = CONNECTIONS_IN_A_WORKER;
        }
        let redis = |url: &str| RedisHandle::new(url, config.redis_command_timeout_ms).with_extra_ca(config.extra_ca_cert_der.clone());
        let folder = PathBuf::from(&config.terminal_fallback_dir);
        let notices = match config.svc_internal_token {
            None => {
                log.warn("SVC_INTERNAL_TOKEN unset; the end of lost runs will not be POSTed to svc", json!({}));
                None
            }
            Some(ref token) => {
                let url = config.svc_internal_url.as_deref().unwrap_or("http://localhost:3000");
                let svc = SvcInternalClient::new_with_extra_ca(url, token, config.extra_ca_cert_der.as_deref()).map_err(|e| e.to_string())?;
                let notifier = HttpRunTerminalNotifier::new(svc.clone(), folder.clone(), log.clone()).at_most(NOTICES_AT_ONCE);
                Some(Notices { notifier, svc, under_way: Mutex::default() })
            }
        };
        let retry = &config.terminal_retry;
        Ok(Arc::new(Self {
            settings: config.reaper.clone(),
            metrics,
            db: PgPool::new(url, pool).map_err(|e| e.to_string())?,
            redis: redis(&config.redis_url),
            health_redis: redis(&config.health_redis_url),
            notices,
            outbox: own.is_none().then(|| (folder, FallbackBackoffMap::with_retry(retry.clone()), Duration::from_millis(retry.interval_ms))),
            own,
            log,
            phase,
        }))
    }

    async fn work(self: Arc<Self>, mut phase: watch::Receiver<Phase>) {
        match phase.wait_for(|now| *now != Phase::Waiting).await {
            Ok(now) if *now == Phase::Working => {}
            _ => return,
        }
        let started = chrono::Utc::now();
        // svc reads it: without one it reports that there is no reaper.
        let mut sign_of_life = ProcessHeartbeatHandle::start(
            self.health_redis.clone(),
            self.settings.health_key_prefix.clone(),
            format!("{}-{}-{}", worker_stable_id(), std::process::id(), started.timestamp_millis()),
            json!({
                "startedAt": started.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                "version": env!("CARGO_PKG_VERSION"),
                "pid": std::process::id(),
            }),
            Duration::from_secs(10),
            30,
            "reaper_heartbeat_write_failed",
            self.log.clone(),
        );

        let mut loops = JoinSet::new();
        macro_rules! every {
            ($every:expr, $failed:literal, $pass:ident) => {{
                let me = Arc::clone(&self);
                loops.spawn(repeat($every, phase.clone(), self.log.clone(), $failed, move || Arc::clone(&me).$pass()));
            }};
        }
        let interval = Duration::from_secs(self.settings.interval_s);
        every!(interval, "reaper_tick_failed", reap);
        every!(interval, "unserviceable_runs_tick_failed", report);
        if let Some((_, _, interval)) = self.outbox {
            every!(interval, "terminal-fallback.tick-failed", empty_outbox);
        }
        if kf_engine::telemetry::is_on() {
            self.metrics.report_reaper();
            every!(MEASURE_EVERY, "runs_not_measured", measure);
        }
        self.log.info("reaper_started", json!({}));

        stopped(&mut phase).await;
        let _ = tokio::join!(sign_of_life.stop(), tokio::time::timeout(LAST_ANSWER, async { while loops.join_next().await.is_some() {} }));
        if let Some(ref notices) = self.notices {
            notices.notifier.begin_closing();
            let mut under_way = std::mem::take(&mut *notices.under_way.lock().expect("notices lock"));
            let _ = tokio::time::timeout(Duration::from_millis(TERMINAL_FLUSH_MS), async { while under_way.join_next().await.is_some() {} }).await;
        }
        self.log.info("reaper_stopped", json!({}));
    }

    async fn reap(self: Arc<Self>) -> Result<(), String> {
        let mut retried = BTreeSet::new();
        let outcome = self.reap_lost_runs(&mut retried).await;
        if !retried.is_empty() {
            wake_workers(&self.redis, &retried.into_iter().collect::<Vec<_>>(), &self.log).await;
        }
        outcome
    }

    async fn reap_lost_runs(&self, retried: &mut BTreeSet<String>) -> Result<(), String> {
        let lost = self.find_stale_running().await.map_err(|e| e.to_string())?;
        if lost.is_empty() {
            return Ok(());
        }
        self.log.info("reaper_found_stale", json!({ "count": lost.len() }));
        for run in lost {
            if *self.phase.borrow() == Phase::Stopping {
                break;
            }
            let id = run.flow_run_id;
            let note = |event: &str| self.log.info(event, json!({ "flowRunId": id.to_string() }));
            if let Some(ref own) = self.own
                && own.is_own(&id.to_string(), LONGEST_WAIT_FOR_A_CLAIM).await.map_err(|e| e.to_string())?
            {
                note("reaper_skipped_own_run");
                continue;
            }
            // Each of these looks again, in the same statement, whether the run is still lost: its worker may only have been slow.
            if should_auto_retry(run.auto_retry, run.attempt.max(0) as u32, run.max_retries.max(0) as u32) {
                match self.revalidate_and_retry(id).await.map_err(|e| e.to_string())?.as_str() {
                    "may-have-written" => note("reaper_not_repeating_a_write"),
                    "retried" => {
                        retried.insert(run.tier);
                        self.metrics.inc_runs_lost("retried");
                        note("reaper_reenqueued_worker_lost");
                        continue;
                    }
                    _ => {
                        note("reaper_skipped_toctou");
                        continue;
                    }
                }
            }
            match self.revalidate_and_fail(id).await.map_err(|e| e.to_string())? {
                Some(ended) => {
                    self.metrics.inc_runs_lost("failed");
                    note("reaper_marked_failed");
                    self.notify(id, ended);
                }
                None => note("reaper_skipped_toctou"),
            }
        }
        Ok(())
    }

    /// So that a run whose worker was lost raises its alert. Not awaited: svc may be away.
    fn notify(&self, flow_run_id: Uuid, ended: EndedRun) {
        let Some(ref notices) = self.notices else { return };
        let text = |name: &str, longest: usize| ended.error.get(name).and_then(Value::as_str).map(|s| s.chars().take(longest).collect::<String>());
        let body = TerminalEventBody {
            status: "FAILED".to_string(),
            error_type: text("type", 64),
            error_message: text("message", 2000),
            finished_at: chrono::DateTime::parse_from_rfc3339(&ended.finished_at)
                .map_or(ended.finished_at, |at| at.to_utc().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            organization_id: ended.organization_id,
            flow_id: ended.flow_id,
            flow_name: ended.flow_name,
            run_finished_sent: Some(false),
        };
        let notifier = notices.notifier.clone();
        let mut under_way = notices.under_way.lock().expect("notices lock");
        while under_way.try_join_next().is_some() {}
        under_way.spawn(async move { notifier.post_terminal(&flow_run_id.to_string(), &body).await });
    }

    /// Nobody ends such a run: a worker that knows its steps may only be on its way, as during a release. But it does not wait
    /// unseen, and svc says in the run itself which steps it waits for.
    async fn report(self: Arc<Self>) -> Result<(), String> {
        let mut kinds: Vec<(UnserviceableRun, usize)> = Vec::new();
        for run in self.find_unserviceable_runs().await.map_err(|e| e.to_string())? {
            match kinds.iter_mut().find(|(kind, _)| kind.tier == run.tier && kind.missing_steps == run.missing_steps) {
                Some((_, runs)) => *runs += 1,
                None => kinds.push((run, 1)),
            }
        }
        for (kind, runs) in kinds {
            self.log.warn(
                "no_worker_for_waiting_runs",
                json!({ "priorityTier": kind.tier, "missingSteps": kind.missing_steps, "flowRunId": kind.flow_run_id.to_string(), "runs": runs }),
            );
        }
        Ok(())
    }

    async fn empty_outbox(self: Arc<Self>) -> Result<(), String> {
        if let (Some((folder, backoff, _)), Some(notices)) = (&self.outbox, &self.notices) {
            drain_terminal_fallback_once(folder, &notices.svc, &self.log, backoff).await;
        }
        Ok(())
    }

    /// What an autoscaler goes by. If it can't be counted, the last number stays: with a 0 the workers would be scaled in.
    async fn measure(self: Arc<Self>) -> Result<(), String> {
        match self.count_waiting_by_tier().await {
            Ok(waiting) => self.metrics.set_runs_waiting(waiting),
            Err(err) => self.log.warn("waiting_runs_not_counted", json!({ "err": err.to_string() })),
        }
        match self.find_unserviceable_runs().await {
            Ok(runs) => self.metrics.set_runs_unserviceable(
                TIERS.iter().map(|tier| (tier.to_string(), runs.iter().filter(|run| run.tier == *tier).count() as i64)).collect(),
            ),
            Err(err) => self.log.warn("unserviceable_runs_not_counted", json!({ "err": err.to_string() })),
        }
        Ok(())
    }

    fn stale_after_s(&self) -> i32 {
        self.settings.stale_after_s as i32
    }

    async fn find_stale_running(&self) -> Result<Vec<LostRun>, RunSourceError> {
        let stale_after_s = self.stale_after_s();
        let sql = r#"SELECT "flowRunId", "priorityTier", "attempt", "maxRetries", "autoRetry" FROM runner_v1.find_stale_running($1::int)"#;
        let rows = self.db.with_client(move |db| async move { db.query_typed(sql, &[(&stale_after_s, Type::INT4)]).await }).await?;
        Ok(rows
            .iter()
            .map(|row| LostRun { flow_run_id: row.get(0), tier: row.get(1), attempt: row.get(2), max_retries: row.get(3), auto_retry: row.get(4) })
            .collect())
    }

    async fn revalidate_and_retry(&self, flow_run_id: Uuid) -> Result<String, RunSourceError> {
        let stale_after_s = self.stale_after_s();
        let sql = "SELECT runner_v1.revalidate_and_retry($1::uuid, $2::int)";
        let row = self.db.with_client(move |db| async move { db.query_typed_one(sql, &[(&flow_run_id, Type::UUID), (&stale_after_s, Type::INT4)]).await }).await?;
        Ok(row.get(0))
    }

    /// None: it is not lost any more. Of two reapers one ends the run and reports it, and the other finds that nothing is to do.
    async fn revalidate_and_fail(&self, flow_run_id: Uuid) -> Result<Option<EndedRun>, RunSourceError> {
        let stale_after_s = self.stale_after_s();
        let sql = "SELECT runner_v1.revalidate_and_fail($1::uuid, $2::int)";
        let row = self.db.with_client(move |db| async move { db.query_typed_one(sql, &[(&flow_run_id, Type::UUID), (&stale_after_s, Type::INT4)]).await }).await?;
        row.get::<_, Option<Value>>(0)
            .map(|ended| serde_json::from_value(ended).map_err(|e| RunSourceError::UnreadableAnswer(format!("decode revalidate_and_fail: {e}"))))
            .transpose()
    }

    async fn find_unserviceable_runs(&self) -> Result<Vec<UnserviceableRun>, RunSourceError> {
        let waiting_for_s = self.settings.unserviceable_after_s as i32;
        let sql = r#"SELECT "flowRunId", "priorityTier", "missingSteps" FROM runner_v1.find_unserviceable_runs($1::int, $2::int)"#;
        let rows = self.db.with_client(move |db| async move { db.query_typed(sql, &[(&WORKER_STALE_AFTER_S, Type::INT4), (&waiting_for_s, Type::INT4)]).await }).await?;
        Ok(rows.iter().map(|row| UnserviceableRun { flow_run_id: row.get(0), tier: row.get(1), missing_steps: row.get(2) }).collect())
    }

    async fn count_waiting_by_tier(&self) -> Result<BTreeMap<String, i64>, RunSourceError> {
        let sql = r#"SELECT "tier", "waiting" FROM runner_v1.count_waiting_by_tier()"#;
        let rows = self.db.with_client(move |db| async move { db.query_typed(sql, &[]).await }).await?;
        Ok(rows.iter().map(|row| (row.get(0), i64::from(row.get::<_, i32>(1)))).collect())
    }
}
