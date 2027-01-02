use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use thiserror::Error;
use tokio::sync::watch;

use crate::logging::WorkerLogger;
use crate::run_source::{RunSource, RunSourceError, TerminalErrorBody};

pub const TERMINAL_WRITE_RETRY_DELAYS_MS: &[u64] = &[250, 250];
pub const OUTAGE_RETRY_MS: u64 = 1_000;
pub const LONGEST_OUTAGE_MS: u64 = 5 * 60_000;
pub const LONGEST_RESERVE_MS: u64 = 8_000;
pub const RUNS_ENDED_BY: f64 = 0.5;
pub const MAX_HEARTBEAT_SILENCE_MS: u64 = 30_000;
pub const MAX_TIMES_GIVEN_BACK: u32 = 10;
pub const UNTIL_ANSWERED_ASK_AGAIN_MS: u64 = 1_000;
/// Longer than the default `statement_timeout` of the worker (`firstWrite.ts`).
pub const UNTIL_ANSWERED_SILENCE_MS: u64 = 40_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UntilAnsweredError {
    Cancelled,
}

/// Port of `untilAnswered` from `runner/src/worker/firstWrite.ts`.
///
/// Asks Postgres until it answers, ending immediately when `cancel_rx` fires.
/// If a single attempt hangs past `silence` (default 40s), doubles `silence` and fires a
/// new attempt while still accepting the first answer from any in-flight call.
/// If the latest attempt fails with `Err`, waits `retry_delay` (default 1s) before retrying.
pub async fn until_answered<T, F, Fut>(
    mut ask: F,
    cancel_rx: &mut watch::Receiver<bool>,
    initial_silence: Duration,
    retry_delay: Duration,
) -> Result<T, UntilAnsweredError>
where
    T: Send + 'static,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, RunSourceError>> + Send + 'static,
{
    if *cancel_rx.borrow() {
        return Err(UntilAnsweredError::Cancelled);
    }
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(usize, Result<T, RunSourceError>)>();
    let mut silence = initial_silence.max(Duration::from_millis(1));
    let mut latest = 0usize;
    let mut next_ask_at = Instant::now();
    let mut wait_for_retry = false;

    loop {
        if !wait_for_retry {
            latest += 1;
            let mine = latest;
            let fut = ask();
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let res = fut.await;
                let _ = tx_c.send((mine, res));
            });
            next_ask_at = Instant::now() + silence;
            silence = silence.saturating_mul(2);
        }
        wait_for_retry = false;
        let sleep_dur = next_ask_at.saturating_duration_since(Instant::now());
        tokio::select! {
            biased;
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    return Err(UntilAnsweredError::Cancelled);
                }
                // Receiver changed to false (not cancelled): keep waiting.
                wait_for_retry = true;
            }
            Some((id, res)) = rx.recv() => {
                match res {
                    Ok(v) => return Ok(v),
                    Err(_) => {
                        if id == latest {
                            next_ask_at = Instant::now() + retry_delay;
                            tokio::select! {
                                biased;
                                _ = cancel_rx.changed() => {
                                    if *cancel_rx.borrow() {
                                        return Err(UntilAnsweredError::Cancelled);
                                    }
                                }
                                _ = tokio::time::sleep(retry_delay) => {}
                            }
                        } else {
                            wait_for_retry = true;
                        }
                    }
                }
            }
            _ = tokio::time::sleep(sleep_dur) => {
                // Silence elapsed with no answer (or retry timer elapsed): fire a new attempt.
            }
        }
    }
}

/// Why a worker ends: it was told to stop, or it failed (`handler.ts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerEnd {
    Stopped,
    Failed,
}

/// Exact `cutOffError` from `runner/src/worker/handler.ts`: `type: "worker_lost"` WITHOUT `details`.
pub fn cut_off_error(why: WorkerEnd, may_have_written: bool, too_often: bool) -> TerminalErrorBody {
    let cause = match why {
        WorkerEnd::Stopped => "The worker that ran this run was stopped before the run was finished.",
        WorkerEnd::Failed => "The worker that ran this run had to end because of an error, before the run was finished.",
    };
    let consequence = if may_have_written {
        "The run may already have changed something, so it was not started again by itself.".to_string()
    } else if too_often {
        format!(
            "That has happened to it more than {MAX_TIMES_GIVEN_BACK} times, so it was not started again by itself. It takes longer than a worker waits for its runs when it is stopped."
        )
    } else {
        "It was not started again by itself, because automatic retries are off or used up.".to_string()
    };
    TerminalErrorBody::simple("worker_lost", format!("{cause} {consequence}"))
}

#[derive(Debug, Error)]
#[error("another worker has taken over this run")]
pub struct RunTakenOverError;

/// Retries a CAS-gated terminal write on transient DB/outage errors
/// (`runner/src/worker/terminalWriteRetry.ts`).
pub async fn write_terminal_with_retry<T, F, Fut>(
    mut op: F,
    log: &WorkerLogger,
    flow_run_id: &str,
    delays_ms: &[u64],
) -> Result<T, RunSourceError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, RunSourceError>>,
{
    let started = Instant::now();
    let mut attempt: usize = 0;
    loop {
        match op().await {
            Ok(v) => return Ok(v),
            Err(err) => {
                let waits_for_db = err.is_transient_away()
                    && started.elapsed() < Duration::from_millis(LONGEST_OUTAGE_MS);
                let delay = delays_ms
                    .get(attempt)
                    .copied()
                    .or(if waits_for_db { Some(OUTAGE_RETRY_MS) } else { None });
                let Some(delay_ms) = delay else {
                    return Err(err);
                };
                attempt += 1;
                log.warn(
                    "terminal_write_retry",
                    json!({
                        "phase": "terminal_writeback",
                        "flowRunId": flow_run_id,
                        "attempt": attempt,
                        "delayMs": delay_ms,
                        "err": err.to_string(),
                    }),
                );
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }
    }
}

/// Ownership check before the first side-effecting write (`runner/src/worker/firstWrite.ts`).
pub async fn begin_writing(
    run_source: Arc<dyn RunSource>,
    flow_run_id: &str,
    enqueue_nonce: &str,
    harmless: bool,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<(), RunTakenOverError> {
    begin_writing_with_timings(
        run_source,
        flow_run_id,
        enqueue_nonce,
        harmless,
        cancel_rx,
        Duration::from_millis(UNTIL_ANSWERED_SILENCE_MS),
        Duration::from_millis(UNTIL_ANSWERED_ASK_AGAIN_MS),
    )
    .await
}

pub async fn begin_writing_with_timings(
    run_source: Arc<dyn RunSource>,
    flow_run_id: &str,
    enqueue_nonce: &str,
    harmless: bool,
    cancel_rx: &mut watch::Receiver<bool>,
    silence: Duration,
    retry_delay: Duration,
) -> Result<(), RunTakenOverError> {
    let fid = flow_run_id.to_string();
    let nonce = enqueue_nonce.to_string();
    match until_answered(
        move || {
            let rs = Arc::clone(&run_source);
            let f = fid.clone();
            let n = nonce.clone();
            async move { rs.record_first_write(&f, &n, harmless).await }
        },
        cancel_rx,
        silence,
        retry_delay,
    )
    .await
    {
        Ok(true) => Ok(()),
        Ok(false) | Err(UntilAnsweredError::Cancelled) => Err(RunTakenOverError),
    }
}

/// Per-run DB heartbeat with overlap latch, `confirm()`, `lost` signal, and abort-on-`Drop`
/// (`runner/src/worker/heartbeat.ts`).
#[derive(Clone)]
pub struct PerRunHeartbeat {
    run_source: Arc<dyn RunSource>,
    flow_run_id: String,
    enqueue_nonce: String,
    interval: Duration,
    max_silence: Duration,
    confirmed_at: Arc<Mutex<Instant>>,
    lost: Arc<AtomicBool>,
    on_lost: Arc<dyn Fn() + Send + Sync>,
    stop_tx: watch::Sender<bool>,
    task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    log: WorkerLogger,
}

impl PerRunHeartbeat {
    pub fn start(
        run_source: Arc<dyn RunSource>,
        flow_run_id: String,
        enqueue_nonce: String,
        interval: Duration,
        on_lost: Arc<dyn Fn() + Send + Sync>,
        log: WorkerLogger,
    ) -> Self {
        Self::start_with_max_silence(
            run_source,
            flow_run_id,
            enqueue_nonce,
            interval,
            Duration::from_millis(MAX_HEARTBEAT_SILENCE_MS),
            on_lost,
            log,
        )
    }

    pub fn start_with_max_silence(
        run_source: Arc<dyn RunSource>,
        flow_run_id: String,
        enqueue_nonce: String,
        interval: Duration,
        max_silence: Duration,
        on_lost: Arc<dyn Fn() + Send + Sync>,
        log: WorkerLogger,
    ) -> Self {
        let lost = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(AtomicBool::new(false));
        let confirmed_at = Arc::new(Mutex::new(Instant::now()));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let rs_c = Arc::clone(&run_source);
        let fid_c = flow_run_id.clone();
        let nonce_c = enqueue_nonce.clone();
        let lost_c = Arc::clone(&lost);
        let inf_c = Arc::clone(&in_flight);
        let conf_c = Arc::clone(&confirmed_at);
        let on_lost_c = Arc::clone(&on_lost);
        let log_c = log.clone();

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                }
                if *stop_rx.borrow() {
                    break;
                }
                if inf_c.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
                    continue;
                }
                let sent_at = Instant::now();
                let res = rs_c.heartbeat(&fid_c, &nonce_c).await;
                inf_c.store(false, Ordering::SeqCst);
                match res {
                    Ok(false) => {
                        log_c.warn(
                            "heartbeat_skipped_stale_attempt",
                            json!({ "flowRunId": fid_c }),
                        );
                        if !lost_c.swap(true, Ordering::SeqCst) {
                            on_lost_c();
                        }
                        break;
                    }
                    Ok(true) => {
                        *conf_c.lock().expect("heartbeat confirmed_at lock") = sent_at;
                    }
                    Err(err) => {
                        log_c.warn(
                            "heartbeat_update_failed",
                            json!({ "flowRunId": fid_c, "err": err.to_string() }),
                        );
                    }
                }
            }
        });
        Self {
            run_source,
            flow_run_id,
            enqueue_nonce,
            interval,
            max_silence,
            confirmed_at,
            lost,
            on_lost,
            stop_tx,
            task: Arc::new(Mutex::new(Some(handle))),
            log,
        }
    }

    pub fn is_recent(&self) -> bool {
        let cap = (self.interval.saturating_mul(2)).min(self.max_silence);
        self.confirmed_at.lock().expect("heartbeat confirmed_at lock").elapsed() <= cap
    }

    /// Force `confirmed_at` backward in tests to exercise stale-heartbeat confirmation.
    pub fn mark_stale_for_test(&self, age: Duration) {
        if let Some(t) = Instant::now().checked_sub(age) {
            *self.confirmed_at.lock().expect("heartbeat confirmed_at lock") = t;
        }
    }

    /// Called before each write (`heartbeat.ts::confirm`). If the last confirmed beat
    /// is older than `min(2 * interval, max_silence)`, loops via `until_answered` until
    /// a beat finishes while still recent (a beat that took too long does NOT count as recent).
    pub async fn confirm(&self, cancel_rx: &mut watch::Receiver<bool>) -> Result<(), RunTakenOverError> {
        if self.is_lost() {
            return Err(RunTakenOverError);
        }
        while !self.is_recent() {
            if *cancel_rx.borrow() || self.is_lost() {
                return Err(RunTakenOverError);
            }
            let rs = Arc::clone(&self.run_source);
            let fid = self.flow_run_id.clone();
            let nonce = self.enqueue_nonce.clone();
            let res = until_answered(
                move || {
                    let rs = Arc::clone(&rs);
                    let f = fid.clone();
                    let n = nonce.clone();
                    async move {
                        let sent_at = Instant::now();
                        rs.heartbeat(&f, &n).await.map(|rows| (sent_at, rows))
                    }
                },
                cancel_rx,
                Duration::from_millis(UNTIL_ANSWERED_SILENCE_MS),
                Duration::from_millis(UNTIL_ANSWERED_ASK_AGAIN_MS),
            )
            .await;
            match res {
                Ok((_, false)) => {
                    self.log.warn(
                        "heartbeat_skipped_stale_attempt",
                        json!({ "flowRunId": self.flow_run_id }),
                    );
                    if !self.lost.swap(true, Ordering::SeqCst) {
                        (self.on_lost)();
                    }
                    return Err(RunTakenOverError);
                }
                Ok((sent_at, true)) => {
                    *self.confirmed_at.lock().expect("heartbeat confirmed_at lock") = sent_at;
                }
                Err(UntilAnsweredError::Cancelled) => {
                    return Err(RunTakenOverError);
                }
            }
        }
        Ok(())
    }

    pub fn is_lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
        if let Some(t) = self.task.lock().expect("heartbeat task lock").take() {
            t.abort();
        }
    }
}

/// Ensures the background heartbeat task ALWAYS stops when its owner leaves scope (including on panic).
pub struct HeartbeatGuard(pub PerRunHeartbeat);

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Reserve portion of total shutdown budget (`runner/src/worker/stopInTime.ts`).
pub fn reserve_of(total_ms: u64) -> u64 {
    LONGEST_RESERVE_MS.min(total_ms / 3)
}

/// Runs `fut` bounded by `ms`. Returns `true` if `fut` completed in time.
pub async fn settles_within<F>(fut: F, ms: u64) -> bool
where
    F: Future<Output = ()>,
{
    tokio::time::timeout(Duration::from_millis(ms), fut)
        .await
        .is_ok()
}

/// Tracks active `(flowRunId, enqueueNonce)` attempts for coordinated stop/give-back on shutdown.
#[derive(Clone, Default)]
pub struct RunningAttempts {
    inner: Arc<Mutex<RunningAttemptsState>>,
    claiming: Arc<tokio::sync::Mutex<()>>,
}

/// The worker has asked for a run and not heard the answer for so long that it can't say which runs are its own.
#[derive(Debug, Error)]
#[error("this worker has had no answer to its last claim, so it does not know whether the run is its own")]
pub struct ClaimUnanswered;

#[derive(Default)]
struct RunningAttemptsState {
    attempts: HashSet<(String, String)>,
    is_stopping: bool,
}

impl RunningAttempts {
    pub fn new() -> Self {
        Self::default()
    }

    /// To be held from before a claim until its run is inserted here: in between, the run is this worker's and nobody knows it.
    pub async fn begin_claim(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.claiming).lock_owned().await
    }

    /// For the reaper in this process: whether this worker is at work on the run. After the sleep of a laptop its heartbeat can
    /// be old although it goes on at once. Holds up no claim, and waits for at most one.
    pub async fn is_own(&self, flow_run_id: &str, longest_wait: Duration) -> Result<bool, ClaimUnanswered> {
        drop(tokio::time::timeout(longest_wait, self.claiming.lock()).await.map_err(|_| ClaimUnanswered)?);
        Ok(self.has_run(flow_run_id))
    }

    /// Insert an active attempt. Returns `true` if the worker is already stopping so the
    /// caller can immediately record its stop (`runner/src/worker/runningAttempts.ts`).
    pub fn insert(&self, flow_run_id: String, enqueue_nonce: String) -> bool {
        let mut st = self.inner.lock().expect("running attempts lock");
        st.attempts.insert((flow_run_id, enqueue_nonce));
        st.is_stopping
    }

    /// Remove a specific `(flow_run_id, enqueue_nonce)` attempt (Job 31.6).
    pub fn remove_attempt(&self, flow_run_id: &str, enqueue_nonce: &str) {
        self.inner
            .lock()
            .expect("running attempts lock")
            .attempts
            .remove(&(flow_run_id.to_string(), enqueue_nonce.to_string()));
    }

    /// Returns `true` if any active attempt for `flow_run_id` is still running.
    pub fn has_run(&self, flow_run_id: &str) -> bool {
        self.inner
            .lock()
            .expect("running attempts lock")
            .attempts
            .iter()
            .any(|(id, _)| id == flow_run_id)
    }

    pub fn remove(&self, flow_run_id: &str) {
        self.inner
            .lock()
            .expect("running attempts lock")
            .attempts
            .retain(|(id, _)| id != flow_run_id);
    }

    /// Mark the worker as stopping and return a snapshot of all currently active attempts.
    pub fn mark_stopping(&self) -> Vec<(String, String)> {
        let mut st = self.inner.lock().expect("running attempts lock");
        st.is_stopping = true;
        st.attempts.iter().cloned().collect()
    }

    pub fn snapshot(&self) -> Vec<(String, String)> {
        self.inner
            .lock()
            .expect("running attempts lock")
            .attempts
            .iter()
            .cloned()
            .collect()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("running attempts lock").attempts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner
            .lock()
            .expect("running attempts lock")
            .attempts
            .is_empty()
    }
}
