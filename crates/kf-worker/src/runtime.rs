use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::config::WorkerConfig;
use crate::fallback::{
    drain_artifact_fallback_once, drain_terminal_fallback_once, warn_if_ephemeral_fallback_dirs,
    FallbackBackoffMap, HttpRunTerminalNotifier,
};
use crate::handler::{handle_claimed_run, HandlerDeps};
use crate::health::HealthServer;
use crate::lifecycle::{
    reserve_of, settles_within, write_terminal_with_retry, RunningAttempts, WorkerEnd,
    RUNS_ENDED_BY, TERMINAL_WRITE_RETRY_DELAYS_MS,
};
use crate::logging::{worker_id, WorkerLogger};
use crate::metrics::WorkerMetrics;
use crate::reaper::Reaper;
use crate::redis_runtime::{
    default_rate_limit_catalog, wake_workers, CancelSubscriber, ProcessHeartbeatHandle,
    RedisCircuitBreaker, RedisHandle, RedisRateLimiter, RedisRunEventEmitter, WakeSubscriber,
};
use crate::run_source::{ClaimedRun, RunSource, RunSourceError};
use crate::services::{S3ArtifactStore, WorkerConversationStore, WorkerRateLimitChecker};
use crate::svc_client::{ConnectorInstanceResolver, SvcInternalClient};

const LONGEST_EMPTY_REST_MS: u64 = 60_000;
const FIRST_CLAIM_BACKOFF_MS: u64 = 1_000;
const LONGEST_CLAIM_BACKOFF_MS: u64 = 30_000;
const CLAIM_SILENCE_WARN_MS: u64 = 40_000;

async fn ask_claimed_until_answered(
    run_source: &Arc<dyn RunSource>,
    worker_id: &str,
    nonce: &str,
    give_up_rx: &mut watch::Receiver<bool>,
    retry_delay: Duration,
    log: &WorkerLogger,
) -> Result<Option<ClaimedRun>, RunSourceError> {
    let start = std::time::Instant::now();
    let mut next_warn_ms = CLAIM_SILENCE_WARN_MS;
    loop {
        if *give_up_rx.borrow() {
            return Err(RunSourceError::TransientAway(
                "stopped asking for lost claim during shutdown".to_string(),
            ));
        }
        match run_source.claimed_run(worker_id, nonce).await {
            Ok(opt) => return Ok(opt),
            Err(err) if err.is_claim_ambiguous() => {
                let elapsed_ms = start.elapsed().as_millis() as u64;
                if elapsed_ms >= next_warn_ms {
                    log.warn(
                        "claim_recovery_still_waiting",
                        json!({ "workerId": worker_id, "nonce": nonce, "elapsedMs": elapsed_ms, "err": err.to_string() }),
                    );
                    next_warn_ms = next_warn_ms.saturating_mul(2);
                }
                tokio::select! {
                    _ = tokio::time::sleep(retry_delay) => {}
                    _ = give_up_rx.changed() => {
                        if *give_up_rx.borrow() {
                            return Err(RunSourceError::TransientAway(
                                "stopped asking for lost claim during shutdown".to_string(),
                            ));
                        }
                    }
                }
            }
            Err(err) => return Err(err),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn claim_once(
    run_source: &Arc<dyn RunSource>,
    worker_id: &str,
    runner_version: &str,
    runner_instance_id: &str,
    tiers: &[String],
    steps: &[String],
    still_on_its_way: Duration,
    retry_delay: Duration,
    give_up_rx: &mut watch::Receiver<bool>,
    log: &WorkerLogger,
    registered_just_now: bool,
) -> Result<(Option<ClaimedRun>, Duration), RunSourceError> {
    let nonce = uuid::Uuid::new_v4().to_string();
    let look_start = std::time::Instant::now();
    match run_source
        .claim_next_run(worker_id, runner_version, runner_instance_id, &nonce)
        .await
    {
        Ok(opt) => Ok((opt, look_start.elapsed())),
        Err(RunSourceError::NotRegistered(msg)) if !registered_just_now => {
            log.warn(
                "worker_not_registered_reregistering",
                json!({ "err": msg }),
            );
            run_source
                .register_worker(
                    worker_id,
                    tiers,
                    steps,
                    Some(runner_version),
                    Some(runner_instance_id),
                )
                .await?;
            Box::pin(claim_once(
                run_source,
                worker_id,
                runner_version,
                runner_instance_id,
                tiers,
                steps,
                still_on_its_way,
                retry_delay,
                give_up_rx,
                log,
                true,
            ))
            .await
        }
        Err(err) if err.is_claim_ambiguous() => {
            log.warn(
                "claim_answer_lost_asking_until_answered",
                json!({ "workerId": worker_id, "nonce": nonce, "err": err.to_string() }),
            );
            let first = ask_claimed_until_answered(
                run_source,
                worker_id,
                &nonce,
                give_up_rx,
                retry_delay,
                log,
            )
            .await?;
            if let Some(run) = first {
                return Ok((Some(run), Duration::ZERO));
            }
            if !still_on_its_way.is_zero() {
                tokio::select! {
                    _ = tokio::time::sleep(still_on_its_way) => {}
                    _ = give_up_rx.changed() => {
                        if *give_up_rx.borrow() {
                            return Err(RunSourceError::TransientAway(
                                "stopped waiting for delayed claim during shutdown".to_string(),
                            ));
                        }
                    }
                }
            }
            let second = ask_claimed_until_answered(
                run_source,
                worker_id,
                &nonce,
                give_up_rx,
                retry_delay,
                log,
            )
            .await?;
            Ok((second, Duration::ZERO))
        }
        Err(err) => Err(err),
    }
}

pub struct WorkerRuntime {
    pub config: WorkerConfig,
    pub log: WorkerLogger,
    pub metrics: WorkerMetrics,
    pub worker_id: String,
    ready: Arc<AtomicBool>,
    stop_claiming_tx: watch::Sender<bool>,
    give_up_asking_tx: watch::Sender<bool>,
    cut_off_tx: watch::Sender<Option<WorkerEnd>>,
    health_server: Option<HealthServer>,
    process_heartbeat: Option<ProcessHeartbeatHandle>,
    cancel_subscriber: CancelSubscriber,
    wake_subscriber: WakeSubscriber,
    terminal_notifier: Option<HttpRunTerminalNotifier>,
    running_attempts: RunningAttempts,
    run_source: Arc<dyn RunSource>,
    loop_task: Option<tokio::task::JoinHandle<()>>,
    beat_task: Option<tokio::task::JoinHandle<()>>,
    drain_task: Option<tokio::task::JoinHandle<()>>,
    reaper: Option<Reaper>,
}

impl WorkerRuntime {
    pub async fn start(
        config: WorkerConfig,
        run_source: Arc<dyn RunSource>,
        log: WorkerLogger,
    ) -> Result<Self, String> {
        let wid = worker_id().to_string();
        let metrics = WorkerMetrics::new(config.concurrency as i64);
        if kf_engine::telemetry::is_on() {
            metrics.report(&wid, &config.tiers);
        }
        let ready = Arc::new(AtomicBool::new(false));
        let (stop_claiming_tx, stop_claiming_rx) = watch::channel(false);
        let (give_up_asking_tx, give_up_asking_rx) = watch::channel(false);
        let (cut_off_tx, cut_off_rx) = watch::channel(None::<WorkerEnd>);

        warn_if_ephemeral_fallback_dirs(
            &log,
            &config.terminal_fallback_dir,
            &config.artifact_fallback_dir,
        );
        if config.allow_private_ips || config.allow_insecure_http {
            log.warn(
                "worker_outbound_guards_relaxed",
                json!({
                    "allowPrivateIps": config.allow_private_ips,
                    "allowInsecureHttp": config.allow_insecure_http
                }),
            );
        }

        let health_server = if let Some(port) = config.health_port {
            let r_flag = Arc::clone(&ready);
            Some(
                HealthServer::start(
                    "0.0.0.0",
                    port,
                    Arc::new(move || r_flag.load(Ordering::SeqCst)),
                    log.clone(),
                )
                .await
                .map_err(|e| format!("failed to bind health server: {e}"))?,
            )
        } else {
            None
        };

        let main_redis = RedisHandle::new(&config.redis_url, config.redis_command_timeout_ms)
            .with_extra_ca(config.extra_ca_cert_der.clone());
        let health_redis =
            RedisHandle::new(&config.health_redis_url, config.redis_command_timeout_ms)
                .with_extra_ca(config.extra_ca_cert_der.clone());
        let stream_redis =
            RedisHandle::new(&config.stream_redis_url, config.redis_command_timeout_ms)
                .with_extra_ca(config.extra_ca_cert_der.clone());

        let svc_client = match (&config.svc_internal_url, &config.svc_internal_token) {
            (Some(u), Some(t)) => Some(
                SvcInternalClient::new_with_extra_ca(u, t, config.extra_ca_cert_der.as_deref())
                    .map_err(|e| e.to_string())?
                    .with_observability(log.clone(), metrics.clone()),
            ),
            _ => None,
        };
        let connector_resolver = svc_client
            .clone()
            .map(|c| ConnectorInstanceResolver::new(c, true));
        let terminal_notifier = svc_client.clone().map(|c| {
            HttpRunTerminalNotifier::new(
                c,
                PathBuf::from(&config.terminal_fallback_dir),
                log.clone(),
            )
        });

        let event_emitter = RedisRunEventEmitter::start(
            stream_redis,
            config.run_events_stream_key.clone(),
            config.run_events_stream_maxlen,
            log.clone(),
        );
        let cancel_subscriber = CancelSubscriber::start(
            main_redis.clone(),
            config.cancel_request_key_prefix.clone(),
            log.clone(),
        );
        let wake_subscriber = WakeSubscriber::start_with_extra_ca(
            config.redis_url.clone(),
            config.tiers.clone(),
            config.extra_ca_cert_der.clone(),
            log.clone(),
        );
        let wake_notify = wake_subscriber.notify();
        let wake_heard = wake_subscriber.heard_flag();
        let breaker = RedisCircuitBreaker::new(
            main_redis.clone(),
            config.llm_breaker_key_prefix.clone(),
            config.llm_breaker_threshold,
            config.llm_breaker_window_sec,
            config.llm_breaker_cooldown_sec,
            log.clone(),
        );

        let hb_payload = json!({
            "workerId": wid,
            "runtime": "rust",
            "version": env!("CARGO_PKG_VERSION"),
            "concurrency": config.concurrency,
            "tiers": config.tiers,
            "startedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        });
        let process_heartbeat = Some(ProcessHeartbeatHandle::start(
            health_redis,
            config.worker_health_key_prefix.clone(),
            wid.clone(),
            hb_payload,
            Duration::from_secs(10),
            30,
            "process_heartbeat_failed",
            log.clone(),
        ));

        let rate_limiter = Arc::new(WorkerRateLimitChecker::new(RedisRateLimiter::new(
            main_redis.clone(),
            default_rate_limit_catalog(&log),
            log.clone(),
        )));
        let allow_insecure_artifact_http =
            config.allow_private_ips || crate::config::is_truthy_env(std::env::var("KINETICFLUX_ALLOW_INSECURE_ARTIFACT_HTTP").ok());
        let artifact_store = connector_resolver.clone().map(|r| {
            Arc::new(S3ArtifactStore::new(
                r,
                allow_insecure_artifact_http,
                config.allow_private_ips,
                config.extra_ca_cert_der.clone(),
            )) as Arc<dyn kf_engine::runtime_services::ArtifactStore>
        });
        let conversation_store = svc_client
            .clone()
            .map(|c| Arc::new(WorkerConversationStore::new(c)) as Arc<dyn kf_engine::runtime_services::ConversationStore>);

        let runner_version = env!("CARGO_PKG_VERSION").to_string();
        let runner_instance_id = std::env::var("WORKER_INSTANCE_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| wid.clone());

        let running_attempts = RunningAttempts::new();
        let deps = HandlerDeps {
            config: config.clone(),
            worker_id: wid.clone(),
            log: log.clone(),
            metrics: metrics.clone(),
            run_source: Arc::clone(&run_source),
            svc_client: svc_client.clone(),
            connector_resolver,
            terminal_notifier: terminal_notifier.clone(),
            event_emitter: Some(event_emitter),
            cancel_subscriber: cancel_subscriber.clone(),
            running_attempts: running_attempts.clone(),
            cut_off_rx,
            artifact_store,
            tier_model_resolver: None,
            circuit_breaker: Some(Arc::new(breaker.clone())),
            conversation_store,
            rate_limiter: Some(rate_limiter),
            manifest_secret_inputs: None,
            heartbeat_max_silence_ms: None,
            wake_redis: Some(main_redis.clone()),
        };

        run_source
            .require_functions()
            .await
            .map_err(|e| format!("database check failed: {e}"))?;
        // Before this worker registers: if it may not reap, it does not start.
        let reaper = if config.with_reaper {
            let reaper = Reaper::start(&config, log.clone(), metrics.clone(), Some(running_attempts.clone())).await.map_err(|e| {
                format!("this worker is to reap as well (WORKER_WITH_REAPER, --with-reaper), but can't: {e} Or turn that off and run the reaper by itself: kf-worker reaper")
            })?;
            Some(reaper)
        } else {
            None
        };

        let js_compile_ms = kf_engine::js_sandbox::warm_js_sandbox()
            .await
            .map_err(|e| format!("js sandbox init failed: {e}"))?;
        log.info(
            "js_sandbox_warmed",
            json!({
                "compileMs": js_compile_ms.as_secs_f64() * 1000.0,
                "compiledBefore": kf_engine::js_sandbox::sandbox_was_compiled_before(),
            }),
        );

        // Beside the start: a first template or schema that comes sooner waits for it.
        tokio::spawn(kf_engine::js_sandbox::warm_libraries());

        let supported_steps = kf_engine::engine::live_worker_step_specs();
        run_source
            .register_worker(
                &wid,
                &config.tiers,
                &supported_steps,
                Some(&runner_version),
                Some(&runner_instance_id),
            )
            .await
            .map_err(|e| format!("failed to register worker: {e}"))?;

        // Dedicated worker heartbeat task (BEAT_MS = 10 s), independent of fallback drain.
        let beat_task = {
            let mut srx = stop_claiming_rx.clone();
            let hb_rs = Arc::clone(&run_source);
            let hb_wid = wid.clone();
            let hb_ver = runner_version.clone();
            let hb_inst = runner_instance_id.clone();
            let hb_tiers = config.tiers.clone();
            let hb_steps = supported_steps.clone();
            let hb_log = log.clone();
            let beat_every = Duration::from_millis(config.worker_beat_interval_ms.max(10));
            Some(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(beat_every) => {
                            if *srx.borrow() {
                                break;
                            }
                            match hb_rs.beat_worker(&hb_wid).await {
                                Ok(true) => {}
                                Ok(false) => {
                                    if !*srx.borrow() {
                                        hb_log.warn("worker_heartbeat_unknown_reregistering", json!({ "workerId": hb_wid }));
                                        let _ = hb_rs.register_worker(&hb_wid, &hb_tiers, &hb_steps, Some(&hb_ver), Some(&hb_inst)).await;
                                    }
                                }
                                Err(err) => {
                                    hb_log.warn("worker_heartbeat_failed", json!({ "err": err.to_string() }));
                                }
                            }
                        }
                        _ = srx.changed() => {
                            if *srx.borrow() {
                                break;
                            }
                        }
                    }
                }
            }))
        };

        // Background fallback drain + circuit breaker refresh loop.
        let drain_task = {
            let mut srx = stop_claiming_rx.clone();
            let t_dir = PathBuf::from(&config.terminal_fallback_dir);
            let a_dir = PathBuf::from(&config.artifact_fallback_dir);
            let l_clone = log.clone();
            let term_backoff = FallbackBackoffMap::with_retry(config.terminal_retry.clone());
            let (term_every, art_every) = (config.terminal_retry.interval_ms, config.artifact_retry.interval_ms);
            let art_backoff = FallbackBackoffMap::with_retry(config.artifact_retry.clone());
            let svc_opt = svc_client.clone();
            let every = |period: Duration| {
                let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticks
            };
            let mut term_ticks = every(Duration::from_millis(term_every));
            let mut art_ticks = every(Duration::from_millis(art_every));
            let mut breaker_ticks = every(Duration::from_secs(15));
            Some(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = term_ticks.tick() => {
                            if let Some(ref svc) = svc_opt {
                                drain_terminal_fallback_once(&t_dir, svc, &l_clone, &term_backoff).await;
                            }
                        }
                        _ = art_ticks.tick() => {
                            if let Some(ref svc) = svc_opt {
                                drain_artifact_fallback_once(&a_dir, svc, &l_clone, &art_backoff).await;
                            }
                        }
                        _ = breaker_ticks.tick() => breaker.refresh().await,
                        _ = srx.changed() => {
                            if *srx.borrow() {
                                break;
                            }
                        }
                    }
                }
            }))
        };

        // Concurrency-bounded RunSource polling loop.
        let sem = Arc::new(Semaphore::new(config.concurrency));
        let poll_ms = config.poll_interval_ms;
        let tiers = config.tiers.clone();
        let loop_steps = supported_steps.clone();
        let mut loop_srx = stop_claiming_rx.clone();
        let mut loop_give_up_rx = give_up_asking_rx;
        let still_on_its_way = Duration::from_millis(config.claim_still_on_its_way_ms);
        let recovery_retry_delay = if config.claim_last_answer_ms < 1_000 {
            Duration::from_millis(25)
        } else {
            Duration::from_millis(100)
        };
        let loop_wid = wid.clone();
        let loop_ver = runner_version.clone();
        let loop_inst = runner_instance_id.clone();
        let loop_log = log.clone();
        let loop_wake_redis = main_redis.clone();
        let loop_wake_notify = Arc::clone(&wake_notify);
        let loop_wake_heard = Arc::clone(&wake_heard);
        let loop_task = Some(tokio::spawn(async move {
            let mut in_flight = JoinSet::new();
            let mut failures: u32 = 0;
            loop {
                if *loop_srx.borrow() {
                    break;
                }
                while in_flight.try_join_next().is_some() {}
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    tokio::select! {
                        _ = in_flight.join_next() => {}
                        _ = loop_srx.changed() => break,
                    }
                    continue;
                };
                // Clear before the look so a wake arriving during claim is not missed (`claimLoop.ts`).
                loop_wake_heard.store(false, Ordering::SeqCst);
                let claiming = deps.running_attempts.begin_claim().await;
                let answer = claim_once(
                    &deps.run_source,
                    &loop_wid,
                    &loop_ver,
                    &loop_inst,
                    &tiers,
                    &loop_steps,
                    still_on_its_way,
                    recovery_retry_delay,
                    &mut loop_give_up_rx,
                    &loop_log,
                    false,
                )
                .await;
                if let Ok((Some(ref claimed), _)) = answer {
                    deps.running_attempts.insert(claimed.flow_run_id.clone(), claimed.enqueue_nonce.clone());
                }
                drop(claiming);
                match answer {
                    Ok((Some(claimed), _)) => {
                        failures = 0;
                        if *loop_srx.borrow() {
                            // Job 31.11: Claim landed after shutdown began — hand back with retries
                            // matching Node `worker-cli.ts:358-361` so a DB blip does not strand it.
                            let pairs = vec![(claimed.flow_run_id.clone(), claimed.enqueue_nonce.clone())];
                            let _ = write_terminal_with_retry(
                                || deps.run_source.record_stop(&pairs),
                                &loop_log,
                                &claimed.flow_run_id,
                                TERMINAL_WRITE_RETRY_DELAYS_MS,
                            )
                            .await;
                            if matches!(
                                write_terminal_with_retry(
                                    || deps.run_source.give_back_run(
                                        &claimed.flow_run_id,
                                        &claimed.enqueue_nonce,
                                        false,
                                    ),
                                    &loop_log,
                                    &claimed.flow_run_id,
                                    TERMINAL_WRITE_RETRY_DELAYS_MS,
                                )
                                .await,
                                Ok(true)
                            ) {
                                wake_workers(&loop_wake_redis, &tiers, &loop_log).await;
                            }
                            deps.running_attempts.remove_attempt(&claimed.flow_run_id, &claimed.enqueue_nonce);
                            drop(permit);
                            break;
                        }
                        let d = deps.clone();
                        let done_notify = Arc::clone(&loop_wake_notify);
                        let done_heard = Arc::clone(&loop_wake_heard);
                        in_flight.spawn(async move {
                            let _p = permit;
                            let _ = handle_claimed_run(&d, claimed).await;
                            done_heard.store(true, Ordering::SeqCst);
                            done_notify.notify_one();
                        });
                    }
                    Ok((None, look_elapsed)) => {
                        failures = 0;
                        drop(permit);
                        // First wait restMs = min(20 * lookMs, 60s), NOT interruptible by wake-up.
                        let rest = look_elapsed
                            .saturating_mul(20)
                            .min(Duration::from_millis(LONGEST_EMPTY_REST_MS));
                        if !rest.is_zero() {
                            tokio::select! {
                                _ = tokio::time::sleep(rest) => {}
                                _ = loop_srx.changed() => {
                                    if *loop_srx.borrow() {
                                        break;
                                    }
                                }
                            }
                        }
                        if *loop_srx.borrow() {
                            break;
                        }
                        // Then wait jittered poll_ms - rest, interruptible immediately by wake-up or finished run.
                        let jitter = 0.75 + rand::random::<f64>() * 0.5;
                        let target_poll = Duration::from_millis(((poll_ms as f64) * jitter) as u64);
                        let remaining = target_poll.saturating_sub(rest);
                        if !remaining.is_zero() && !loop_wake_heard.load(Ordering::SeqCst) {
                            tokio::select! {
                                _ = tokio::time::sleep(remaining) => {}
                                _ = loop_wake_notify.notified() => {}
                                _ = loop_srx.changed() => {
                                    if *loop_srx.borrow() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        drop(permit);
                        if *loop_srx.borrow() {
                            break;
                        }
                        failures = failures.saturating_add(1);
                        let exp = FIRST_CLAIM_BACKOFF_MS.saturating_mul(1u64 << (failures - 1).min(10));
                        let jitter = 0.5 + rand::random::<f64>();
                        let backoff_ms = ((exp.min(LONGEST_CLAIM_BACKOFF_MS)) as f64 * jitter) as u64;
                        loop_log.warn(
                            "run_source_claim_failed",
                            json!({ "err": err.to_string(), "failures": failures, "backoffMs": backoff_ms }),
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                            _ = loop_srx.changed() => {
                                if *loop_srx.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            while in_flight.join_next().await.is_some() {}
        }));

        // Mark ready only after every listener and background task is live.
        ready.store(true, Ordering::SeqCst);
        // Not sooner: a run that only this worker can start would be reported as one that nobody can.
        if let Some(ref reaper) = reaper {
            reaper.begin();
        }
        log.info("worker_started", json!({ "concurrency": config.concurrency, "tiers": config.tiers }));

        Ok(Self {
            config,
            log,
            metrics,
            worker_id: wid,
            ready,
            stop_claiming_tx,
            give_up_asking_tx,
            cut_off_tx,
            health_server,
            process_heartbeat,
            cancel_subscriber,
            wake_subscriber,
            terminal_notifier,
            running_attempts,
            run_source,
            loop_task,
            beat_task,
            drain_task,
            reaper,
        })
    }

    pub fn health_port(&self) -> Option<u16> {
        self.health_server.as_ref().map(|h| h.port)
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    /// Graceful two-phase shutdown matching `stopInTime.ts`.
    /// Returns `true` if everything drained cleanly inside the shutdown budget.
    pub async fn shutdown(&mut self) -> bool {
        let (_tx, rx) = watch::channel(false);
        self.shutdown_with_hurry(rx).await
    }

    /// Graceful two-phase shutdown supporting a second-signal `hurry` cutoff, immediate
    /// `record_stop` at the first signal, and a plain TTY notice when stdout is a terminal.
    pub async fn shutdown_with_hurry(&mut self, hurry_rx: watch::Receiver<bool>) -> bool {
        let limit = Duration::from_millis(self.config.shutdown_drain_timeout_ms);
        match self.reaper.take() {
            // Beside each other: neither takes time from the other one.
            Some(reaper) => tokio::join!(self.stop_worker(hurry_rx), reaper.stop(limit)).0,
            None => self.stop_worker(hurry_rx).await,
        }
    }

    async fn stop_worker(&mut self, mut hurry_rx: watch::Receiver<bool>) -> bool {
        use std::io::IsTerminal as _;

        self.ready.store(false, Ordering::SeqCst);
        self.metrics.set_worker_places(0);
        // Phase 1: stop claiming new runs, while letting already-running runs finish!
        let _ = self.stop_claiming_tx.send(true);
        if let Some(bt) = self.beat_task.take() {
            bt.abort();
        }
        struct TimerAbortOnDrop(Option<tokio::task::JoinHandle<()>>);
        impl Drop for TimerAbortOnDrop {
            fn drop(&mut self) {
                if let Some(h) = self.0.take() {
                    h.abort();
                }
            }
        }
        let give_up_tx = self.give_up_asking_tx.clone();
        let last_answer_ms = self.config.claim_last_answer_ms;
        let _give_up_timer = TimerAbortOnDrop(Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(last_answer_ms)).await;
            let _ = give_up_tx.send(true);
        })));
        if let Some(ref notifier) = self.terminal_notifier {
            notifier.begin_closing();
        }
        self.log.info("worker_shutdown_started", json!({}));

        let total_ms = self.config.shutdown_drain_timeout_ms;
        let reserve_ms = reserve_of(total_ms);
        let drain_budget_ms = total_ms.saturating_sub(reserve_ms);

        // Record stop on all currently running attempts immediately so a SIGKILL during
        // drain still carries `stoppedNonce` (matching Node `attempts.stopping()`).
        let active = self.running_attempts.mark_stopping();
        let active_count = active.len();
        if !active.is_empty() {
            let rs = Arc::clone(&self.run_source);
            let stop_log = self.log.clone();
            let _ = settles_within(
                async move {
                    if let Err(err) = rs.record_stop(&active).await {
                        stop_log.warn(
                            "worker_stop_not_recorded",
                            json!({ "err": err.to_string(), "count": active_count }),
                        );
                    }
                },
                (reserve_ms / 8).max(500),
            )
            .await;
        }
        // Write the TTY waiting line AFTER record_stop and ignore EIO (e.g. terminal closed on SIGHUP).
        if std::io::stdout().is_terminal() && active_count > 0 {
            use std::io::Write as _;
            let wait_s = drain_budget_ms.div_ceil(1000);
            let noun = if active_count == 1 { "run" } else { "runs" };
            let mut out = std::io::stdout().lock();
            let _ = writeln!(
                out,
                "Waiting for {active_count} {noun} to finish, up to {wait_s} s. Press Ctrl+C again to stop now."
            );
        }

        let mut complete = true;
        if let Some(mut task) = self.loop_task.take() {
            let drained = if *hurry_rx.borrow() {
                false
            } else {
                tokio::select! {
                    _ = &mut task => true,
                    _ = tokio::time::sleep(Duration::from_millis(drain_budget_ms)) => false,
                    _ = async {
                        while !*hurry_rx.borrow() {
                            if hurry_rx.changed().await.is_err() {
                                std::future::pending::<()>().await;
                            }
                        }
                    } => false,
                }
            };
            if !drained {
                self.log
                    .warn("shutdown_drain_timeout", json!({ "reserveMs": reserve_ms }));
                // Re-record stop on any attempts still active before cutting off (matches `worker-cli.ts`).
                let still_running = self.running_attempts.snapshot();
                if !still_running.is_empty() {
                    let rs = Arc::clone(&self.run_source);
                    let stop_log = self.log.clone();
                    let count = still_running.len();
                    let _ = settles_within(
                        async move {
                            if let Err(err) = rs.record_stop(&still_running).await {
                                stop_log.warn(
                                    "worker_stop_not_recorded",
                                    json!({ "err": err.to_string(), "count": count }),
                                );
                            }
                        },
                        (reserve_ms / 8).max(250),
                    )
                    .await;
                }
                // Phase 2 (reserve begins): NOW signal running runs to cut off & finish via end_cut_off.
                let _ = self.cut_off_tx.send(Some(WorkerEnd::Stopped));
                let end_ms = ((reserve_ms as f64) * RUNS_ENDED_BY) as u64;
                let ended = settles_within(
                    async {
                        let _ = (&mut task).await;
                    },
                    end_ms,
                )
                .await;
                if !ended {
                    complete = false;
                    // R1c.10: stop all running step tasks FIRST so no write can go out after give_back_run.
                    task.abort();
                    let _ = settles_within(
                        async {
                            let _ = (&mut task).await;
                        },
                        (end_ms / 4).max(50),
                    )
                    .await;
                    let remaining_attempts = self.running_attempts.snapshot();
                    let _ = settles_within(
                        async {
                            if !remaining_attempts.is_empty() {
                                let _ = self.run_source.record_stop(&remaining_attempts).await;
                                for (rid, nonce) in remaining_attempts {
                                    let _ = self.run_source.give_back_run(&rid, &nonce, false).await;
                                }
                            }
                        },
                        end_ms / 2,
                    )
                    .await;
                    self.log.warn("runs_left_to_the_reaper", json!({}));
                }
            }
        }

        drop(_give_up_timer);
        if let Some(t) = self.drain_task.take() {
            t.abort();
        }
        self.cancel_subscriber.stop();
        self.wake_subscriber.stop();
        if let Some(ref mut hb) = self.process_heartbeat {
            hb.stop().await;
        }
        if let Some(ref mut hs) = self.health_server {
            hs.close().await;
        }
        self.log
            .info("worker_shutdown_complete", json!({ "complete": complete }));
        complete
    }
}
