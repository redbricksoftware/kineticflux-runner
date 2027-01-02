use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use kf_worker::agent::AgentCommand;
use kf_worker::config::{assert_svc_internal_config, WorkerConfig};
use kf_worker::logging::WorkerLogger;
use kf_worker::metrics::WorkerMetrics;
use kf_worker::pg_run_source::PostgresRunSource;
use kf_worker::probe::{start_probe_server, ProbeServerOptions};
use kf_worker::reaper::Reaper;
use kf_worker::run_source::RunSource;
use kf_worker::runtime::WorkerRuntime;
use kf_worker::signals::Signals;
use kf_worker::telemetry::{Telemetry, TelemetrySettings, LAST_SPANS_MS};
use kf_worker::triggers::{start_triggers_server, TriggersServerOptions};
use serde_json::json;

const REAPER_STOPS_WITHIN: Duration = Duration::from_secs(10);

#[derive(Debug, Parser)]
#[command(name = "kf-worker", about = "KineticFlux Rust worker runtime")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Validate config and exit immediately without starting listeners.
    #[arg(long)]
    check_config: bool,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start a flow-execution worker. The same as no command.
    Worker {
        /// Repeat or end the runs of lost workers, too, so that no reaper of its own is needed (falls back to
        /// WORKER_WITH_REAPER env). The database user then needs both roles, kf_runner and kf_reaper.
        #[arg(long)]
        with_reaper: bool,
        /// Test connections for svc, too, as `probe` does (falls back to WORKER_WITH_PROBE env).
        #[arg(long)]
        with_probe: bool,
        /// Listen to queues for svc, too, as `triggers` does (falls back to WORKER_WITH_TRIGGERS env).
        #[arg(long)]
        with_triggers: bool,
        /// The priority tiers whose runs it takes, separated by commas (falls back to WORKER_TIERS env, default all).
        #[arg(short, long)]
        tiers: Option<String>,
        /// How many runs it takes at once (falls back to WORKER_CONCURRENCY env, default 4).
        #[arg(short, long)]
        concurrency: Option<String>,
    },
    /// Start the reaper, which repeats or ends the runs of lost workers.
    Reaper,
    /// Start the internal HTTP credential-test server (no database, no Redis).
    Probe {
        /// Bind address (falls back to PROBE_HOST env, default 127.0.0.1).
        #[arg(long)]
        host: Option<String>,
        /// Listen port (falls back to PROBE_PORT env, default 8090).
        #[arg(short, long)]
        port: Option<u16>,
    },
    /// On-Prem Agent: execute the runs of the cloud in your own network (no database, no Redis).
    #[command(subcommand)]
    Agent(AgentCommand),
    /// Start the internal WebSocket server that runs queue triggers for svc (no database, no Redis).
    Triggers {
        /// Bind address (falls back to TRIGGERS_HOST env, default 127.0.0.1).
        #[arg(long)]
        host: Option<String>,
        /// Listen port (falls back to TRIGGERS_PORT env, default 8091).
        #[arg(short, long)]
        port: Option<u16>,
    },
    /// Ask the running mode whether it is well (the health check of the container image).
    Healthcheck,
}

/// Ends the process with an error that a person can read, and that is in the log too.
fn boot_failed(log: &WorkerLogger, event: &str, err: &str) -> ! {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr().lock(), "{err}");
    log.error(event, json!({ "err": err }));
    std::process::exit(1);
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Some(Commands::Healthcheck) = cli.command {
        if let Err(err) = kf_worker::healthcheck::run() {
            eprintln!("{err}");
            std::process::exit(1);
        }
        return;
    }
    let log = WorkerLogger::stdout();

    if let Err(err) = kf_engine::settings::check() {
        log.error("worker_config_invalid", json!({ "err": err }));
        std::process::exit(1);
    }
    if let Some(Commands::Agent(command)) = cli.command {
        let code = kf_worker::agent::command(command).await.unwrap_or_else(|why| {
            eprintln!("{why}");
            1
        });
        std::process::exit(code);
    }
    let telemetry = TelemetrySettings::from_env(&log).unwrap_or_else(|err| boot_failed(&log, "telemetry_config_invalid", &err));
    // After the settings of the mode are checked: what is wrong there must not wait for a collector.
    let start_telemetry = || telemetry.map(|settings| settings.start().unwrap_or_else(|err| boot_failed(&log, "telemetry_config_invalid", &err)));
    match cli.command {
        Some(Commands::Probe { host, port }) => {
            let telemetry = start_telemetry();
            let options = ProbeServerOptions { host, port, log: Some(log.clone()), ..Default::default() };
            let mut server = start_probe_server(options).await.unwrap_or_else(|err| boot_failed(&log, "probe_boot_failed", &err));
            wait_for_termination_signal(&log).await;
            server.stop().await;
            end(telemetry).await
        }
        Some(Commands::Triggers { host, port }) => {
            let telemetry = start_telemetry();
            let options = TriggersServerOptions { host, port, log: Some(log.clone()), ..Default::default() };
            let server = start_triggers_server(options).await.unwrap_or_else(|err| boot_failed(&log, "triggers_boot_failed", &err));
            wait_for_termination_signal(&log).await;
            server.stop().await;
            end(telemetry).await
        }
        _ => {}
    }

    let on = |flag: bool| flag.then(|| "true".to_string());
    let (with_reaper, with_probe, with_triggers, tiers, concurrency) = match cli.command {
        Some(Commands::Worker { with_reaper, with_probe, with_triggers, ref tiers, ref concurrency }) => {
            (on(with_reaper), on(with_probe), on(with_triggers), tiers.clone(), concurrency.clone())
        }
        _ => Default::default(),
    };
    let loaded = WorkerConfig::from_lookup(|name| {
        let option = match name {
            "WORKER_WITH_REAPER" => &with_reaper,
            "WORKER_WITH_PROBE" => &with_probe,
            "WORKER_WITH_TRIGGERS" => &with_triggers,
            "WORKER_TIERS" => &tiers,
            "WORKER_CONCURRENCY" => &concurrency,
            _ => &None,
        };
        option.clone().or_else(|| std::env::var(name).ok())
    });
    let cfg = match loaded {
        Ok(c) => c,
        Err(err) => {
            log.error("worker_config_invalid", json!({ "err": err.to_string() }));
            std::process::exit(1);
        }
    };
    if let Err(err) = assert_svc_internal_config(Some(&log)) {
        log.error("worker_svc_config_invalid", json!({ "err": err.to_string() }));
        std::process::exit(1);
    }
    let Some(ref db_url) = cfg.database_url else {
        log.error(
            "worker_database_url_missing",
            json!({ "err": "DATABASE_URL is required to start kf-worker" }),
        );
        std::process::exit(1);
    };
    if cli.check_config {
        log.info("worker_config_ok", json!({}));
        return;
    }
    if matches!(cli.command, Some(Commands::Reaper)) {
        let telemetry = start_telemetry();
        let metrics = WorkerMetrics::default();
        let reaper = match Reaper::start(&cfg, log.clone(), metrics, None).await {
            Ok(reaper) => reaper,
            Err(err) => {
                log.error("reaper_boot_failed", json!({ "err": err }));
                std::process::exit(1);
            }
        };
        reaper.begin();
        wait_for_termination_signal(&log).await;
        reaper.stop(REAPER_STOPS_WITHIN).await;
        end(telemetry).await
    }

    let telemetry = start_telemetry();
    let time_to_stop = Duration::from_millis(cfg.shutdown_drain_timeout_ms);
    let pg_opts = kf_worker::pg_run_source::PgPoolOptions::from_worker_config(&cfg);
    let run_source: Arc<dyn RunSource> = match PostgresRunSource::new_with_options(db_url, pg_opts) {
        Ok(pg) => {
            log.info("worker_run_source_postgres", json!({}));
            Arc::new(pg)
        }
        Err(err) => {
            log.error("worker_pg_config_invalid", json!({ "err": err.to_string() }));
            std::process::exit(1);
        }
    };
    // Before the worker takes runs: a wrong setting of these must not end a process that is already at work.
    let (with_probe, with_triggers) = (cfg.with_probe, cfg.with_triggers);
    let mut probe = None;
    if with_probe {
        let options = ProbeServerOptions { log: Some(log.clone()), ..Default::default() };
        probe = Some(start_probe_server(options).await.unwrap_or_else(|err| boot_failed(&log, "probe_boot_failed", &err)));
    }
    let mut triggers = None;
    if with_triggers {
        let options = TriggersServerOptions { log: Some(log.clone()), ..Default::default() };
        triggers = Some(start_triggers_server(options).await.unwrap_or_else(|err| boot_failed(&log, "triggers_boot_failed", &err)));
    }
    let mut runtime = match WorkerRuntime::start(cfg, run_source, log.clone()).await {
        Ok(r) => r,
        Err(err) => {
            log.error("worker_boot_failed", json!({ "err": err }));
            std::process::exit(1);
        }
    };

    let mut signals = Signals::listen();
    log.info("signal_received", json!({ "signal": signals.next().await }));
    let stopping_since = Instant::now();
    let (hurry_rx, signal_watcher) = signals.watch_hurry(log.clone());
    let others = async {
        let probe = async {
            if let Some(probe) = probe.as_mut() {
                probe.stop().await;
            }
        };
        let triggers = async {
            if let Some(triggers) = triggers {
                triggers.stop().await;
            }
        };
        tokio::join!(probe, triggers)
    };
    // The runs decide how long the stop takes, and whether it was complete.
    let (complete, _) = tokio::join!(runtime.shutdown_with_hurry(hurry_rx), tokio::time::timeout(time_to_stop, others));
    if let Some(telemetry) = telemetry {
        // Whoever stops us ends the process after this time. Half a second is in the reserve of a stop.
        let left = time_to_stop.saturating_sub(stopping_since.elapsed());
        telemetry.stop(left.clamp(Duration::from_millis(500), Duration::from_millis(LAST_SPANS_MS))).await;
    }
    signal_watcher.abort();
    std::process::exit(if complete { 0 } else { 1 });
}

async fn wait_for_termination_signal(log: &WorkerLogger) {
    let signal = Signals::listen().next().await;
    log.info("signal_received", json!({ "signal": signal }));
}

/// The end of a mode that has stopped in order.
async fn end(telemetry: Option<Telemetry>) -> ! {
    if let Some(telemetry) = telemetry {
        telemetry.stop(Duration::from_millis(LAST_SPANS_MS)).await;
    }
    std::process::exit(0);
}
