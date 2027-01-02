//! The log lines of steps on their way to the cloud: one request at a time, and never more in memory than `MAX_WAITING`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use super::cloud::CloudClient;
use crate::logging::WorkerLogger;

const AT_ONCE: usize = 100;
const MAX_WAITING: usize = 1000;
/// How long the report of a run waits for the last lines.
const LAST_LINES_TIMEOUT: Duration = Duration::from_secs(5);
// What the cloud takes.
const MAX_ID_CHARS: usize = 64;
const MAX_MESSAGE_BYTES: usize = 1024;
const MAX_META_BYTES: usize = 4096;

/// Without secrets.
#[derive(Clone)]
pub struct LogEntry {
    pub vertex_id: String,
    pub level: &'static str,
    pub message: String,
    pub details: Option<Value>,
}

impl LogEntry {
    pub(super) fn to_wire(&self) -> Value {
        let mut entry = json!({
            "vertexId": self.vertex_id.chars().take(MAX_ID_CHARS).collect::<String>(),
            "level": self.level,
            "message": short_message(&self.message),
        });
        if let Some(details) = self.details.as_ref().filter(|details| details.is_object()) {
            let bytes = details.to_string().len();
            entry["meta"] = match bytes > MAX_META_BYTES {
                true => json!({ "_truncated": true, "_reason": "too_large", "_originalBytes": bytes }),
                false => details.clone(),
            };
        }
        entry
    }
}

fn short_message(message: &str) -> String {
    const CUT: &str = "[truncated]";
    match message.len() {
        0 => "(empty message)".to_string(),
        ..=MAX_MESSAGE_BYTES => message.to_string(),
        _ => format!("{}{CUT}", &message[..message.floor_char_boundary(MAX_MESSAGE_BYTES - CUT.len())]),
    }
}

#[derive(Default)]
struct Waiting {
    entries: VecDeque<LogEntry>,
    /// Since the last note about it, and the step of the last one.
    dropped: usize,
    dropped_of: String,
    is_closed: bool,
}

impl Waiting {
    fn add(&mut self, entry: LogEntry) {
        if self.is_closed {
            return; // of work that a step has left behind
        }
        if self.entries.len() >= MAX_WAITING {
            let oldest = self.entries.pop_front().expect("the queue is full");
            self.dropped += 1;
            self.dropped_of = oldest.vertex_id;
        }
        self.entries.push_back(entry);
    }

    fn take(&mut self) -> Vec<LogEntry> {
        let mut batch = Vec::new();
        if self.dropped > 0 {
            let entries = if self.dropped == 1 { "entry" } else { "entries" };
            batch.push(LogEntry {
                vertex_id: std::mem::take(&mut self.dropped_of),
                level: "warn",
                message: format!("[agent] log delivery backlog exceeded {MAX_WAITING} entries — {} earlier log {entries} dropped", self.dropped),
                details: None,
            });
            self.dropped = 0;
        }
        let count = (AT_ONCE - batch.len()).min(self.entries.len());
        batch.extend(self.entries.drain(..count));
        batch
    }
}

pub struct LogBatcher {
    waiting: Arc<(Mutex<Waiting>, Notify)>,
    sender: Mutex<Option<JoinHandle<()>>>,
    log: WorkerLogger,
    run: String,
}

fn warn_lost(log: &WorkerLogger, run: &str, count: usize, why: String) {
    log.warn("logEmit: cloud log post failed (best-effort, dropping)", json!({ "flowRunId": run, "droppedEntries": count, "err": why }));
}

impl LogBatcher {
    pub fn start(cloud: Arc<CloudClient>, run: String, log: WorkerLogger) -> Self {
        let waiting: Arc<(Mutex<Waiting>, Notify)> = Arc::default();
        let sender = tokio::spawn({
            let (waiting, run, log) = (Arc::clone(&waiting), run.clone(), log.clone());
            async move {
                loop {
                    let (batch, is_closed) = {
                        let mut waiting = waiting.0.lock().expect("log queue");
                        (waiting.take(), waiting.is_closed)
                    };
                    if !batch.is_empty() {
                        if let Err(e) = cloud.post_logs(&run, &batch).await {
                            warn_lost(&log, &run, batch.len(), e.to_string());
                        }
                    } else if is_closed {
                        return;
                    } else {
                        waiting.1.notified().await;
                    }
                }
            }
        });
        Self { waiting, sender: Mutex::new(Some(sender)), log, run }
    }

    pub fn add(&self, entry: LogEntry) {
        self.waiting.0.lock().expect("log queue").add(entry);
        self.waiting.1.notify_one();
    }

    /// Sends what is left, for some seconds, and takes nothing more.
    pub async fn finish(&self) {
        self.waiting.0.lock().expect("log queue").is_closed = true;
        self.waiting.1.notify_one();
        let Some(mut sender) = self.sender.lock().expect("log sender").take() else { return };
        if tokio::time::timeout(LAST_LINES_TIMEOUT, &mut sender).await.is_err() {
            sender.abort();
            let left = self.waiting.0.lock().expect("log queue").entries.len();
            let why = format!("the log was not delivered within {} ms, its last lines may be missing", LAST_LINES_TIMEOUT.as_millis());
            warn_lost(&self.log, &self.run, left, why);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(number: usize) -> LogEntry {
        LogEntry { vertex_id: format!("step-{number}"), level: "info", message: number.to_string(), details: None }
    }

    /// The cloud is not there at all, so nothing leaves before the queue is full.
    fn full(more: usize) -> Waiting {
        let waiting = (0..MAX_WAITING + more).fold(Waiting::default(), |mut waiting, number| {
            waiting.add(entry(number));
            waiting
        });
        assert_eq!(waiting.entries.len(), MAX_WAITING);
        waiting
    }

    #[test]
    fn a_full_queue_loses_the_oldest_and_says_so() {
        let mut waiting = full(3);
        let batch = waiting.take();
        assert_eq!(batch.len(), AT_ONCE);
        assert_eq!((batch[0].vertex_id.as_str(), batch[0].level), ("step-2", "warn"));
        assert_eq!(batch[0].message, "[agent] log delivery backlog exceeded 1000 entries — 3 earlier log entries dropped");
        assert_eq!(batch[1].message, "3");
        assert_eq!(waiting.take()[0].message, "102");
        assert!(full(1).take()[0].message.ends_with("1 earlier log entry dropped"));
        assert_eq!(full(0).take()[0].message, "0");
    }

    #[test]
    fn a_line_fits_into_what_the_cloud_takes() {
        let long = LogEntry { vertex_id: "v".repeat(100), level: "info", message: "ü".repeat(600), details: Some(json!({ "a": "x".repeat(5000) })) }.to_wire();
        assert_eq!(long["vertexId"].as_str().unwrap().len(), 64);
        let message = long["message"].as_str().unwrap();
        assert!(message.ends_with("ü[truncated]") && message.len() <= 1024, "{}", message.len());
        assert_eq!(long["meta"]["_truncated"], true);
        assert_eq!(LogEntry { message: String::new(), ..entry(1) }.to_wire()["message"], "(empty message)");
    }
}
