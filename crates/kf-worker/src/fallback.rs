use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{watch, Semaphore};
use uuid::Uuid;

use crate::logging::WorkerLogger;
use crate::svc_client::{ArtifactRecordEntry, SvcClientError, SvcInternalClient, TerminalEventBody};

pub const DEFAULT_UNLINK_QUARANTINE_THRESHOLD: u32 = 5;
pub const DEFAULT_STALE_WARN_COOLDOWN_MS: u64 = 3_600_000;
pub const DEFAULT_STALE_AFTER_MS: u64 = 7 * 86_400_000;
pub const TERMINAL_RETRY_DELAYS_MS: &[u64] = &[0, 250, 1000];
pub const TERMINAL_FLUSH_MS: u64 = 3_000;

fn is_valid_uuid(s: &str) -> bool {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .expect("uuid regex")
    });
    re.is_match(s)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn warn_if_ephemeral_fallback_dirs(
    log: &WorkerLogger,
    terminal_dir: &str,
    artifact_dir: &str,
) {
    for (name, dir) in [
        ("TERMINAL_FALLBACK_DIR", terminal_dir),
        ("ARTIFACT_FALLBACK_DIR", artifact_dir),
    ] {
        if dir.starts_with("/tmp") {
            log.warn(
                "fallback_dir_ephemeral",
                json!({
                    "env": name,
                    "dir": dir,
                    "detail": "fallback dir sits under ephemeral /tmp; mount persistent storage in production",
                }),
            );
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct BackoffState {
    pub failure_count: u32,
    pub next_eligible_at_ms: u64,
    pub post_unlink_failures: u32,
}

/// When a saved event goes out again. Shorter waits than in Node (30 seconds to half an hour): a run shows its end only then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackRetry {
    pub interval_ms: u64,
    pub stale_after_ms: u64,
    pub base_ms: u64,
    pub cap_ms: u64,
    pub quarantine_after: u32,
}

impl Default for FallbackRetry {
    fn default() -> Self {
        Self { interval_ms: 15_000, stale_after_ms: DEFAULT_STALE_AFTER_MS, base_ms: 5_000, cap_ms: 300_000, quarantine_after: DEFAULT_UNLINK_QUARANTINE_THRESHOLD }
    }
}

#[derive(Clone, Default)]
pub struct FallbackBackoffMap {
    retry: FallbackRetry,
    inner: Arc<Mutex<HashMap<PathBuf, BackoffState>>>,
}

impl FallbackBackoffMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_retry(retry: FallbackRetry) -> Self {
        Self { retry, ..Self::default() }
    }

    fn compute_next(now: u64, failure_count: u32, base_ms: u64, cap_ms: u64) -> u64 {
        let exp = failure_count.saturating_sub(1).min(20);
        let raw = base_ms.saturating_mul(1u64 << exp);
        let capped = raw.min(cap_ms);
        let jitter_pct = (rand::random::<f64>() - 0.5) * 0.2;
        let jittered = (capped as f64 * (1.0 + jitter_pct)).max(0.0) as u64;
        now.saturating_add(jittered)
    }

    fn bump(&self, path: &Path, base_ms: u64, cap_ms: u64, tick_start: u64) {
        let mut map = self.inner.lock().expect("backoff map lock");
        let prev = map.get(path).cloned().unwrap_or_default();
        let next_count = prev.failure_count.saturating_add(1);
        map.insert(
            path.to_path_buf(),
            BackoffState {
                failure_count: next_count,
                next_eligible_at_ms: Self::compute_next(tick_start, next_count, base_ms, cap_ms),
                post_unlink_failures: prev.post_unlink_failures,
            },
        );
    }

    fn reconcile_dir(&self, dir: &Path, listed: &HashSet<PathBuf>) {
        let mut map = self.inner.lock().expect("backoff map lock");
        map.retain(|k, _| !k.starts_with(dir) || listed.contains(k));
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("backoff map lock").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

async fn quarantine_file(path: &Path, reason: &str) -> std::io::Result<()> {
    let dest = format!("{}.quarantined-{reason}-{}", path.display(), now_ms());
    tokio::fs::rename(path, dest).await
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalEventFallbackFile {
    pub flow_run_id: String,
    pub ts: String,
    pub body: TerminalEventBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactFallbackFile {
    pub flow_run_id: String,
    pub organization_id: String,
    pub ts: String,
    pub records: Vec<ArtifactRecordEntry>,
}

/// Atomically persist a terminal event to `<dir>/<flowRunId>.json`.
/// Pins `flow_run_id` to canonical UUID grammar to prevent path traversal.
pub async fn persist_terminal_fallback(
    dir: &Path,
    flow_run_id: &str,
    body: &TerminalEventBody,
) -> Result<PathBuf, String> {
    if !is_valid_uuid(flow_run_id) {
        return Err(format!(
            "invalid flowRunId for fallback terminal-event path: {flow_run_id}"
        ));
    }
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| e.to_string())?;
    let file = dir.join(format!("{flow_run_id}.json"));
    let tmp = dir.join(format!("{flow_run_id}.json.tmp"));
    let payload = TerminalEventFallbackFile {
        flow_run_id: flow_run_id.to_string(),
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        body: body.clone(),
    };
    let raw = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    tokio::fs::write(&tmp, raw.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    tokio::fs::rename(&tmp, &file)
        .await
        .map_err(|e| e.to_string())?;
    Ok(file)
}

/// Atomically persist an artifact batch to `<dir>/<flowRunId>.<uuid>.json`.
pub async fn persist_artifact_fallback(
    dir: &Path,
    flow_run_id: &str,
    organization_id: &str,
    records: &[ArtifactRecordEntry],
) -> Result<PathBuf, String> {
    if !is_valid_uuid(flow_run_id) {
        return Err(format!(
            "invalid flowRunId for fallback artifact path: {flow_run_id}"
        ));
    }
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| e.to_string())?;
    let file = dir.join(format!("{flow_run_id}.{}.json", Uuid::new_v4()));
    let tmp = dir.join(format!("{}.tmp", file.file_name().unwrap().to_string_lossy()));
    let payload = ArtifactFallbackFile {
        flow_run_id: flow_run_id.to_string(),
        organization_id: organization_id.to_string(),
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        records: records.to_vec(),
    };
    let raw = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
    tokio::fs::write(&tmp, raw.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    tokio::fs::rename(&tmp, &file)
        .await
        .map_err(|e| e.to_string())?;
    Ok(file)
}

/// Generic single drain pass mirroring `runner/src/worker/fallbackDrain.ts`.
pub async fn drain_fallback_dir_once<T, P, F, Fut>(
    dir: &Path,
    log_prefix: &str,
    log: &WorkerLogger,
    backoff: &FallbackBackoffMap,
    stale_after_ms: u64,
    base_backoff_ms: u64,
    cap_backoff_ms: u64,
    permanent_statuses: &[u16],
    parse: P,
    mut post: F,
) where
    P: Fn(&str) -> Result<T, String>,
    F: FnMut(T) -> Fut,
    Fut: std::future::Future<Output = Result<(), SvcClientError>>,
{
    let mut rd = match tokio::fs::read_dir(dir).await {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            log.warn(
                &format!("{log_prefix}.list-failed"),
                json!({ "dir": dir.display().to_string(), "err": e.to_string() }),
            );
            return;
        }
    };

    let mut targets = Vec::new();
    while let Ok(Some(entry)) = rd.next_entry().await {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            targets.push(path);
        }
    }
    let listed: HashSet<PathBuf> = targets.iter().cloned().collect();
    backoff.reconcile_dir(dir, &listed);

    for path in targets {
        let tick_start = now_ms();
        let eligible_at = backoff
            .inner
            .lock()
            .expect("backoff map lock")
            .get(&path)
            .map(|s| s.next_eligible_at_ms)
            .unwrap_or(0);
        if eligible_at > tick_start {
            continue;
        }

        let meta = match tokio::fs::metadata(&path).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                backoff.inner.lock().expect("backoff map lock").remove(&path);
                continue;
            }
            Err(e) => {
                log.warn(
                    &format!("{log_prefix}.stat-failed"),
                    json!({ "file": path.display().to_string(), "err": e.to_string() }),
                );
                continue;
            }
        };

        let mtime_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(tick_start);
        if tick_start.saturating_sub(mtime_ms) > stale_after_ms {
            log.warn(
                &format!("{log_prefix}.stale-batch-skipped"),
                json!({ "file": path.display().to_string() }),
            );
            let mut map = backoff.inner.lock().expect("backoff map lock");
            let prev = map.get(&path).cloned().unwrap_or_default();
            map.insert(
                path,
                BackoffState {
                    failure_count: prev.failure_count,
                    next_eligible_at_ms: tick_start.saturating_add(DEFAULT_STALE_WARN_COOLDOWN_MS),
                    post_unlink_failures: prev.post_unlink_failures,
                },
            );
            continue;
        }

        let raw = match tokio::fs::read_to_string(&path).await {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                backoff.inner.lock().expect("backoff map lock").remove(&path);
                continue;
            }
            Err(e) => {
                log.warn(
                    &format!("{log_prefix}.read-failed"),
                    json!({ "file": path.display().to_string(), "err": e.to_string() }),
                );
                backoff.bump(&path, base_backoff_ms, cap_backoff_ms, tick_start);
                continue;
            }
        };

        let parsed = match parse(&raw) {
            Ok(p) => p,
            Err(err) => {
                log.warn(
                    &format!("{log_prefix}.malformed-skip"),
                    json!({ "file": path.display().to_string(), "err": err }),
                );
                backoff.bump(&path, base_backoff_ms, cap_backoff_ms, tick_start);
                continue;
            }
        };

        if let Err(err) = post(parsed).await {
            let status = err.status();
            if permanent_statuses.contains(&status) {
                match quarantine_file(&path, "permanent").await {
                    Ok(()) => {
                        backoff.inner.lock().expect("backoff map lock").remove(&path);
                        log.warn(
                            &format!("{log_prefix}.quarantined-permanent"),
                            json!({ "file": path.display().to_string(), "status": status }),
                        );
                    }
                    Err(qe) => {
                        log.error(
                            &format!("{log_prefix}.quarantine-failed"),
                            json!({ "file": path.display().to_string(), "reason": "permanent", "err": qe.to_string() }),
                        );
                        backoff.bump(&path, base_backoff_ms, cap_backoff_ms, tick_start);
                    }
                }
                continue;
            }
            log.warn(
                &format!("{log_prefix}.post-failed"),
                json!({ "file": path.display().to_string(), "status": status, "err": err.to_string() }),
            );
            backoff.bump(&path, base_backoff_ms, cap_backoff_ms, tick_start);
            continue;
        }

        match tokio::fs::remove_file(&path).await {
            Ok(()) => {
                backoff.inner.lock().expect("backoff map lock").remove(&path);
                log.info(
                    &format!("{log_prefix}.batch-drained"),
                    json!({ "file": path.display().to_string() }),
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                backoff.inner.lock().expect("backoff map lock").remove(&path);
            }
            Err(e) => {
                let mut prev = backoff
                    .inner
                    .lock()
                    .expect("backoff map lock")
                    .get(&path)
                    .cloned()
                    .unwrap_or_default();
                prev.post_unlink_failures = prev.post_unlink_failures.saturating_add(1);
                if prev.post_unlink_failures >= backoff.retry.quarantine_after {
                    let _ = quarantine_file(&path, "unlinkable").await;
                    backoff.inner.lock().expect("backoff map lock").remove(&path);
                    log.warn(
                        &format!("{log_prefix}.quarantined-unlinkable"),
                        json!({ "file": path.display().to_string(), "postUnlinkFailures": prev.post_unlink_failures }),
                    );
                } else {
                    log.error(
                        &format!("{log_prefix}.unlink-failed-after-post"),
                        json!({ "file": path.display().to_string(), "err": e.to_string(), "postUnlinkFailures": prev.post_unlink_failures }),
                    );
                    backoff.inner.lock().expect("backoff map lock").insert(
                        path.clone(),
                        BackoffState {
                            failure_count: prev.failure_count.saturating_add(1),
                            next_eligible_at_ms: FallbackBackoffMap::compute_next(
                                tick_start,
                                prev.failure_count.saturating_add(1),
                                base_backoff_ms,
                                cap_backoff_ms,
                            ),
                            post_unlink_failures: prev.post_unlink_failures,
                        },
                    );
                }
            }
        }
    }
}

pub async fn drain_terminal_fallback_once(
    dir: &Path,
    svc: &SvcInternalClient,
    log: &WorkerLogger,
    backoff: &FallbackBackoffMap,
) {
    drain_fallback_dir_once(
        dir,
        "terminal-fallback",
        log,
        backoff,
        backoff.retry.stale_after_ms,
        backoff.retry.base_ms,
        backoff.retry.cap_ms,
        &[400, 413, 422],
        |raw| {
            let parsed: TerminalEventFallbackFile =
                serde_json::from_str(raw).map_err(|e| format!("not valid JSON: {e}"))?;
            if parsed.flow_run_id.is_empty()
                || parsed.body.organization_id.is_empty()
                || parsed.body.flow_id.is_empty()
                || !matches!(
                    parsed.body.status.as_str(),
                    "FAILED" | "SUCCEEDED" | "TIMED_OUT" | "CANCELLED"
                )
            {
                return Err("missing or invalid terminal fallback fields".to_string());
            }
            Ok(parsed)
        },
        |file| async move { svc.post_terminal_event(&file.flow_run_id, &file.body).await },
    )
    .await;
}

pub async fn drain_artifact_fallback_once(
    dir: &Path,
    svc: &SvcInternalClient,
    log: &WorkerLogger,
    backoff: &FallbackBackoffMap,
) {
    drain_fallback_dir_once(
        dir,
        "artifact-fallback",
        log,
        backoff,
        backoff.retry.stale_after_ms,
        backoff.retry.base_ms,
        backoff.retry.cap_ms,
        &[400, 413, 422],
        |raw| {
            let parsed: ArtifactFallbackFile =
                serde_json::from_str(raw).map_err(|e| format!("not valid JSON: {e}"))?;
            if parsed.flow_run_id.is_empty()
                || parsed.organization_id.is_empty()
                || parsed.records.is_empty()
            {
                return Err("missing or invalid artifact fallback fields".to_string());
            }
            Ok(parsed)
        },
        |file| async move {
            let subs = svc.post_artifacts(&file.flow_run_id, &file.records).await?;
            // Best-effort reconcile (61-F1): artifact rows already landed.
            if let Err(err) = svc.reconcile_artifacts(&file.flow_run_id, &subs).await {
                log.warn(
                    "artifact-fallback.reconcile-failed",
                    json!({ "flowRunId": file.flow_run_id, "err": err.to_string() }),
                );
            }
            Ok(())
        },
    )
    .await;
}

/// Live terminal event notifier with `[0, 250, 1000]` ms inline retries and disk fallback outbox.
#[derive(Clone)]
pub struct HttpRunTerminalNotifier {
    svc: SvcInternalClient,
    fallback_dir: PathBuf,
    log: WorkerLogger,
    closing_tx: watch::Sender<bool>,
    closing_rx: watch::Receiver<bool>,
    retry_delays_ms: Vec<u64>,
    places: Arc<Semaphore>,
}

impl HttpRunTerminalNotifier {
    pub fn new(svc: SvcInternalClient, fallback_dir: PathBuf, log: WorkerLogger) -> Self {
        let (closing_tx, closing_rx) = watch::channel(false);
        Self {
            svc,
            fallback_dir,
            log,
            closing_tx,
            closing_rx,
            retry_delays_ms: TERMINAL_RETRY_DELAYS_MS.to_vec(),
            places: Arc::new(Semaphore::new(Semaphore::MAX_PERMITS)),
        }
    }

    /// Posts at most so many events at a time. The others wait, saved on the disk.
    pub fn at_most(mut self, events: usize) -> Self {
        self.places = Arc::new(Semaphore::new(events));
        self
    }

    pub fn with_retry_delays_ms(mut self, delays: Vec<u64>) -> Self {
        self.retry_delays_ms = delays;
        self
    }

    pub fn begin_closing(&self) {
        let _ = self.closing_tx.send(true);
    }

    /// Delivers a terminal event, never returning an error.
    /// Job 31.5: writes the fallback file BEFORE the first POST so a hanging `svc` during
    /// shutdown cannot lose the event when the task is aborted; removes it on success or
    /// permanent 400/413/422 rejection.
    pub async fn post_terminal(&self, flow_run_id: &str, body: &TerminalEventBody) {
        let mut persisted_path: Option<PathBuf> =
            match persist_terminal_fallback(&self.fallback_dir, flow_run_id, body).await {
                Ok(path) => Some(path),
                Err(pe) => {
                    self.log.warn(
                        "terminal-event pre-post fallback persist failed",
                        json!({ "flowRunId": flow_run_id, "evStatus": body.status, "err": pe }),
                    );
                    None
                }
            };
        let mut rx = self.closing_rx.clone();
        let _place = match self.places.try_acquire() {
            Ok(place) => Some(place),
            Err(_) => {
                let place = tokio::select! {
                    place = self.places.acquire() => place.ok(),
                    _ = rx.changed() => None,
                };
                if let Some(ref path) = persisted_path {
                    // The process ends, or the outbox has delivered it meanwhile.
                    if place.is_none() || !tokio::fs::try_exists(path).await.unwrap_or(true) {
                        return;
                    }
                }
                place
            }
        };
        for (i, &delay_ms) in self.retry_delays_ms.iter().enumerate() {
            if delay_ms > 0 {
                let wait = Duration::from_millis(delay_ms + (rand::random::<u64>() % 100));
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = rx.changed() => {}
                }
            }
            match self.svc.post_terminal_event(flow_run_id, body).await {
                Ok(()) => {
                    if let Some(path) = persisted_path.take() {
                        let _ = tokio::fs::remove_file(&path).await;
                    }
                    return;
                }
                Err(err) => {
                    let status = err.status();
                    if matches!(status, 400 | 413 | 422) {
                        if let Some(path) = persisted_path.take() {
                            let _ = tokio::fs::remove_file(&path).await;
                        }
                        self.log.warn(
                            "terminal-event POST rejected; dropping",
                            json!({ "status": status, "flowRunId": flow_run_id, "evStatus": body.status }),
                        );
                        return;
                    }
                    let is_last = i + 1 == self.retry_delays_ms.len() || *rx.borrow();
                    if !is_last {
                        continue;
                    }
                    if let Some(path) = persisted_path {
                        self.log.warn(
                            "terminal-event POST failed after retries; keeping persisted fallback",
                            json!({
                                "status": status,
                                "flowRunId": flow_run_id,
                                "evStatus": body.status,
                                "file": path.display().to_string(),
                            }),
                        );
                    } else {
                        match persist_terminal_fallback(&self.fallback_dir, flow_run_id, body).await {
                            Ok(path) => {
                                self.log.warn(
                                    "terminal-event POST failed after retries; persisted to fallback queue",
                                    json!({
                                        "status": status,
                                        "flowRunId": flow_run_id,
                                        "evStatus": body.status,
                                        "file": path.display().to_string(),
                                    }),
                                );
                            }
                            Err(pe) => {
                                self.log.error(
                                    "terminal-event fallback persist failed; dropping",
                                    json!({ "status": status, "flowRunId": flow_run_id, "err": pe }),
                                );
                            }
                        }
                    }
                    return;
                }
            }
        }
    }
}
