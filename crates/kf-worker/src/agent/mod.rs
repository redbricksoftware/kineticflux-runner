//! The On-Prem Agent: this program in the network of a customer. It has no database and no Redis. The cloud tells it
//! over a stream of events about its runs; it executes them with the engine of the worker and reports over HTTPS.

mod cloud;
mod connection;
mod credentials;
mod dispatcher;
mod key;
mod log_batcher;
mod stream;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Subcommand;
use serde_json::json;
use tokio::sync::{Notify, Semaphore};

use crate::config::{DEFAULT_ABORT_GRACE_MS, extra_ca_from_env, is_truthy_env, read_bounded_int_env_with};
use crate::logging::WorkerLogger;
use crate::signals::Signals;
use cloud::CloudClient;
use credentials::Credentials;
use dispatcher::Dispatcher;
use key::AgentKey;
use stream::{End, Event, Pace};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// Make this machine an On-Prem Agent, with a registration token from the admin console.
    Register {
        /// Agent UUID from the admin console.
        #[arg(long)]
        agent_id: String,
        /// The one-time token. Others on this machine can see it while the command runs: better use a file.
        #[arg(long)]
        registration_token: Option<String>,
        /// A file with the one-time token. Without it, AGENT_REGISTRATION_TOKEN is read.
        #[arg(long)]
        registration_token_file: Option<PathBuf>,
        /// Address of the KineticFlux cloud, such as https://api.example.com.
        #[arg(long)]
        cloud_url: String,
    },
    /// Let this On-Prem Agent receive stored secrets, with an enrolment code from the admin console.
    Enrol {
        /// The enrolment code. Others on this machine can see it while the command runs: better use a file.
        #[arg(long)]
        code: Option<String>,
        /// A file with the enrolment code. Without it, AGENT_ENROLMENT_CODE is read.
        #[arg(long)]
        code_file: Option<PathBuf>,
    },
    /// Wait for runs and execute them, until Ctrl+C or SIGTERM.
    Run,
}

/// What the steps of a flow may reach. The defaults are as strict as in the cloud.
pub struct Network {
    allow_private_ips: bool,
    allow_insecure_http: bool,
    allow_insecure_artifact_http: bool,
    extra_ca: Option<Vec<u8>>,
}

pub struct Settings {
    max_concurrent: u32,
    heartbeat: Duration,
    drain_timeout: Duration,
    max_run_timeout_s: u64,
    abort_grace: Duration,
    network: Network,
    /// Of the agent itself. No run may show them.
    own_secrets: Vec<String>,
}

fn setting(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

impl Settings {
    fn from_env(credentials: &Credentials) -> Result<Self, String> {
        let number = |name, default, least, most| read_bounded_int_env_with(name, default, least, most, setting).map(|value| value as u64).map_err(|e| e.to_string());
        let allow_private_ips = is_truthy_env(setting("KINETICFLUX_ALLOW_PRIVATE_IPS"));
        Ok(Self {
            max_concurrent: match credentials.max_concurrent {
                Some(runs) => runs,
                None => number("WORKER_AGENT_MAX_CONCURRENT", 5, 1, 10_000)? as u32,
            },
            heartbeat: Duration::from_millis(number("WORKER_AGENT_HEARTBEAT_INTERVAL_MS", 15_000, 100, 3_600_000)?),
            drain_timeout: Duration::from_secs(number("WORKER_AGENT_DRAIN_TIMEOUT_S", 60, 0, 2_147_483)?),
            max_run_timeout_s: number("WORKER_MAX_RUN_TIMEOUT_S", 3600, 1, 2_147_483)?,
            abort_grace: Duration::from_millis(number("WORKER_ABORT_GRACE_MS", DEFAULT_ABORT_GRACE_MS as i64, 0, 300_000)?),
            network: Network {
                allow_private_ips,
                allow_insecure_http: is_truthy_env(setting("KINETICFLUX_ALLOW_INSECURE_HTTP")),
                allow_insecure_artifact_http: allow_private_ips || is_truthy_env(setting("KINETICFLUX_ALLOW_INSECURE_ARTIFACT_HTTP")),
                extra_ca: extra_ca()?,
            },
            own_secrets: credentials.agent_key.iter().map(|key| key.private_key.clone()).chain([credentials.session_token.clone()]).collect(),
        })
    }
}

fn extra_ca() -> Result<Option<Vec<u8>>, String> {
    extra_ca_from_env(setting).map_err(|e| e.to_string())
}

/// The exit code. An error is for the person who has typed the command.
pub async fn command(command: AgentCommand) -> Result<i32, String> {
    let log = WorkerLogger::agent();
    match command {
        AgentCommand::Register { agent_id, registration_token, registration_token_file, cloud_url } => {
            let token = one_time_text(registration_token_file.as_deref(), "AGENT_REGISTRATION_TOKEN", registration_token)?.ok_or(
                "No registration token provided. Supply --registration-token-file <path> (preferred), set AGENT_REGISTRATION_TOKEN, or pass --registration-token <ott> (dev-only on shared hosts).",
            )?;
            register(&log, &agent_id, &token, &cloud_url).await?;
        }
        AgentCommand::Enrol { code, code_file } => {
            let code = one_time_text(code_file.as_deref(), "AGENT_ENROLMENT_CODE", code)?
                .ok_or("No enrolment code. Supply --code-file <path> (preferred), set AGENT_ENROLMENT_CODE, or pass --code <code>.")?;
            enrol(&log, &code).await?;
        }
        AgentCommand::Run => return run(log).await,
    }
    Ok(0)
}

/// From the file, else from the environment, else from the command line, where others can see it.
fn one_time_text(file: Option<&Path>, variable: &str, typed: Option<String>) -> Result<Option<String>, String> {
    if let Some(path) = file {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
        return match text.trim() {
            "" => Err(format!("{} is empty. Put the one-time text from the admin console into that file.", path.display())),
            text => Ok(Some(text.to_string())),
        };
    }
    Ok(setting(variable).or(typed).map(|text| text.trim().to_string()).filter(|text| !text.is_empty()))
}

async fn register(log: &WorkerLogger, agent_id: &str, token: &str, cloud_url: &str) -> Result<(), String> {
    let place = credentials::path()?;
    log.info("Registering agent with cloud", json!({ "agentId": agent_id, "cloudUrl": cloud_url }));
    let credentials = CloudClient::register(cloud_url, agent_id, token, AgentKey::create(), extra_ca()?.as_deref()).await?;
    credentials.write().map_err(|e| format!("The On-Prem Agent is registered, but {e}. Ask an administrator for a new registration token and register again."))?;
    let message = format!("Registration successful — credentials saved to {}. Start the agent with: kf-worker agent run", place.display());
    let mut about = json!({ "agentId": credentials.agent_id, "sseUrl": credentials.sse_url });
    if let Some(key) = &credentials.agent_key {
        about["keyFingerprint"] = key.fingerprint().into();
    }
    log.info(&message, about);
    Ok(())
}

async fn enrol(log: &WorkerLogger, code: &str) -> Result<(), String> {
    let credentials = Credentials::read()?;
    refuse_expired(&credentials)?;
    let key = AgentKey::create();
    CloudClient::of(&credentials, String::new(), extra_ca()?.as_deref())?.enrol(&credentials.agent_id, code, &key).await?;
    let about = json!({ "agentId": credentials.agent_id, "keyFingerprint": key.fingerprint() });
    let credentials = Credentials { agent_key: Some(key), ..credentials };
    credentials.write().map_err(|e| format!("The new key could not be saved ({e}). Ask an administrator for a new code and enrol again."))?;
    log.info("Key enrolled. Compare the fingerprint with the one in the admin console, then restart the agent.", about);
    Ok(())
}

fn refuse_expired(credentials: &Credentials) -> Result<(), String> {
    match credentials.is_expired() {
        true => Err(format!("Agent session token expired at {}. Re-register with: kf-worker agent register", credentials.expires_at.as_deref().unwrap_or_default())),
        false => Ok(()),
    }
}

async fn run(log: WorkerLogger) -> Result<i32, String> {
    let mut signals = Signals::listen();
    log.info("Starting kineticflux agent...", json!({}));
    let credentials = Credentials::read()?;
    log.info("Loaded credentials", json!({ "agentId": credentials.agent_id, "cloudUrl": credentials.cloud_url }));
    refuse_expired(&credentials)?;
    let settings = Settings::from_env(&credentials)?;
    log.register_secrets(settings.own_secrets.iter().map(String::as_str));
    if let Some(key) = &credentials.agent_key {
        keep_memory_off_disk();
        log.info("This agent is enrolled for stored secrets", json!({ "keyFingerprint": key.fingerprint() }));
    }
    let instance = crate::instance_name::random();
    log.info("runner_instance_up", json!({ "instance": instance, "host": crate::logging::worker_stable_id(), "pid": std::process::id(), "version": VERSION }));
    kf_engine::js_sandbox::warm_js_sandbox().await.map_err(|e| format!("js sandbox init failed: {e}"))?;
    tokio::spawn(kf_engine::js_sandbox::warm_libraries());

    let extra_ca = settings.network.extra_ca.clone();
    let cloud = Arc::new(CloudClient::of(&credentials, instance, extra_ca.as_deref())?);
    let (max_concurrent, drain_timeout) = (settings.max_concurrent, settings.drain_timeout);
    log.info("Local concurrency cap", json!({ "maxConcurrent": max_concurrent }));
    let dispatcher = Arc::new(Dispatcher {
        cloud,
        settings,
        log: log.clone(),
        slots: Arc::new(Semaphore::new(max_concurrent as usize)),
        at_work: Mutex::new(HashSet::new()),
        is_leaving: AtomicBool::new(false),
        rejected: Notify::new(),
    });
    log.info("Agent is running. Press Ctrl+C to stop.", json!({}));

    let is_looking = Arc::new(AtomicBool::new(false));
    let bearer = format!("Bearer {}", credentials.session_token);
    let stream = stream::follow(&credentials.sse_url, &bearer, extra_ca.as_deref(), Pace::default(), |event| match event {
        Event::Connected { agent_id } => {
            log.info("Connected to cloud via SSE", json!({ "agentId": agent_id }));
            tokio::spawn(take_missed_runs(Arc::clone(&dispatcher), Arc::clone(&is_looking)));
        }
        Event::RunAssigned { flow_run_id } => {
            log.info("Run assigned", json!({ "flowRunId": flow_run_id }));
            dispatcher.assign(flow_run_id);
        }
        Event::Problem(why) => log.warn("SSE error — will reconnect", json!({ "err": why })),
    });
    let is_asked_to_stop = tokio::select! {
        end = stream => {
            match end {
                End::Revoked { reason } => log.warn("Agent revoked by cloud — draining then shutting down", json!({ "reason": reason })),
                End::Failed(why) => log.error("SSE stream permanently failed — draining and exiting", json!({ "err": why })),
            }
            false
        }
        // It is in the log already.
        _ = dispatcher.rejected.notified() => false,
        signal = signals.next() => {
            log.info(&format!("Received {signal}, shutting down..."), json!({}));
            true
        }
    };

    // A run that is taken now would be cut off by the exit.
    dispatcher.is_leaving.store(true, Ordering::SeqCst);
    let (mut hurry, _) = signals.watch_hurry(log.clone());
    let is_drained = tokio::select! {
        all = tokio::time::timeout(drain_timeout, dispatcher.slots.acquire_many(max_concurrent)) => all.is_ok(),
        _ = hurry.wait_for(|hurries| *hurries) => false,
    };
    if is_drained {
        log.info("All runs drained, exiting cleanly", json!({}));
    } else {
        let left = dispatcher.at_work.lock().expect("runs at work").len();
        log.info(&format!("{left} runs still in flight after {}s — forcing exit", drain_timeout.as_secs()), json!({}));
    }
    Ok(if is_drained && is_asked_to_stop { 0 } else { 1 })
}

/// The runs that the cloud has announced while the stream was away.
async fn take_missed_runs(dispatcher: Arc<Dispatcher>, is_looking: Arc<AtomicBool>) {
    let log = &dispatcher.log;
    if is_looking.swap(true, Ordering::SeqCst) {
        return log.info("Reconnect reconciliation already in progress — skipping this connect", json!({}));
    }
    match dispatcher.cloud.assigned_runs().await {
        Ok((runs, malformed)) => {
            if malformed > 0 {
                log.warn("Reconnect reconciliation: cloud returned malformed entries — skipped", json!({ "malformed": malformed }));
            }
            match runs.len() {
                0 => log.info("Reconnect reconciliation: no missed runs", json!({})),
                count => {
                    runs.into_iter().for_each(|run| dispatcher.assign(run));
                    log.info("Reconnect reconciliation: dispatched missed runs", json!({ "missedRuns": count, "dispatched": count }));
                }
            }
        }
        Err(e) => log.warn("Reconnect reconciliation failed (non-fatal — cloud sweeper remains the backstop)", json!({ "err": e.to_string() })),
    }
    is_looking.store(false, Ordering::SeqCst);
}

/// The memory of an agent can have stored secrets in it: a crash must not write it to a file.
fn keep_memory_off_disk() {
    #[cfg(unix)]
    {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: only reads `none`.
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) };
    }
}
