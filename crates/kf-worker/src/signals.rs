//! SIGTERM, SIGINT and SIGHUP, also for a process that is number 1 in its container.

use std::time::{Duration, Instant};

use serde_json::json;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::logging::WorkerLogger;

/// A second signal so soon is the same one: a terminal and npm each pass it on.
const SAME_SIGNAL: Duration = Duration::from_secs(2);

#[cfg(unix)]
pub struct Signals([(&'static str, tokio::signal::unix::Signal); 3]);

#[cfg(unix)]
impl Signals {
    /// From now on no signal ends the process by itself.
    pub fn listen() -> Self {
        use tokio::signal::unix::{SignalKind, signal};
        let kinds = [("SIGTERM", SignalKind::terminate()), ("SIGINT", SignalKind::interrupt()), ("SIGHUP", SignalKind::hangup())];
        Self(kinds.map(|(name, kind)| (name, signal(kind).expect("install a signal handler"))))
    }

    pub async fn next(&mut self) -> &'static str {
        let [(term, on_term), (int, on_int), (hup, on_hup)] = &mut self.0;
        tokio::select! {
            _ = on_term.recv() => term,
            _ = on_int.recv() => int,
            _ = on_hup.recv() => hup,
        }
    }
}

#[cfg(not(unix))]
pub struct Signals;

#[cfg(not(unix))]
impl Signals {
    pub fn listen() -> Self {
        Self
    }

    pub async fn next(&mut self) -> &'static str {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
        "SIGINT"
    }
}

impl Signals {
    /// After the first signal: turns to true when another one says that the runs are not to be waited for.
    pub fn watch_hurry(mut self, log: WorkerLogger) -> (watch::Receiver<bool>, JoinHandle<()>) {
        let first_at = Instant::now();
        let (hurry_tx, hurry_rx) = watch::channel(false);
        let watcher = tokio::spawn(async move {
            // To the end of the process, so that no later signal can kill it in the middle of its last work.
            loop {
                let signal = self.next().await;
                if first_at.elapsed() > SAME_SIGNAL && !*hurry_tx.borrow() {
                    log.warn("told to stop again; the runs are not waited for any longer", json!({ "signal": signal }));
                    hurry_tx.send_replace(true);
                }
            }
        });
        (hurry_rx, watcher)
    }
}
