use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use kf_engine::redact::{CompiledSecrets, SecretTexts};
use serde_json::{Map, Value};

pub const REDACTION_CENSOR: &str = "[REDACTED]";

/// Credential field names redacted recursively in every structured JSON log entry.
const CREDENTIAL_FIELD_NAMES: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "accesskeyid",
    "secretaccesskey",
    "privatekey",
    "clientsecret",
    "refreshtoken",
    "accesstoken",
    "bottoken",
    "consumersecret",
    "accountkey",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-internal-signature",
    "svcinternaltoken",
    "svc_internal_token",
    "sessiontoken",
    "registrationtoken",
    "enrolmentcode",
];

/// Returns the deployment-stable half of this process's worker identity (RES-RUN-12).
/// Defaults to hostname when `WORKER_STABLE_ID` is unset.
pub fn worker_stable_id() -> &'static str {
    static STABLE: OnceLock<String> = OnceLock::new();
    STABLE
        .get_or_init(|| {
            if let Ok(val) = std::env::var("WORKER_STABLE_ID") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
            host_name()
        })
        .as_str()
}

pub fn host_name() -> String {
    [std::env::var("HOSTNAME").ok(), std::fs::read_to_string("/etc/hostname").ok()]
        .into_iter()
        .flatten()
        .map(|name| name.trim().to_string())
        .find(|name| !name.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

/// Process identity shaped as `<stableId>:<pid>`.
pub fn worker_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| format!("{}:{}", worker_stable_id(), std::process::id()))
        .as_str()
}

pub trait LogSink: Send + Sync {
    fn write_line(&self, line: &str);
}

#[derive(Default)]
pub struct StdoutLogSink;

impl LogSink for StdoutLogSink {
    fn write_line(&self, line: &str) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
    }
}

#[derive(Clone, Default)]
pub struct MemoryLogSink {
    lines: Arc<Mutex<Vec<String>>>,
}

impl MemoryLogSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().expect("log sink lock").clone()
    }
}

impl LogSink for MemoryLogSink {
    fn write_line(&self, line: &str) {
        self.lines.lock().expect("log sink lock").push(line.to_string());
    }
}

/// Recursively redact credential keys and secret values from a JSON value.
pub fn redact_json_value(val: Value, secrets: &SecretTexts) -> Value {
    let compiled = secrets.long_set();
    let _ = compiled;
    match val {
        Value::String(s) => Value::String(secrets.redact_text(&s)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(|v| redact_json_value(v, secrets)).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if CREDENTIAL_FIELD_NAMES.contains(&lower.as_str()) {
                    out.insert(k, Value::String(REDACTION_CENSOR.to_string()));
                } else if lower == "creds" {
                    if let Value::Object(mut inner) = v {
                        if inner.contains_key("value") {
                            inner.insert("value".to_string(), Value::String(REDACTION_CENSOR.to_string()));
                        }
                        out.insert(k, redact_json_value(Value::Object(inner), secrets));
                    } else {
                        out.insert(k, redact_json_value(v, secrets));
                    }
                } else {
                    out.insert(k, redact_json_value(v, secrets));
                }
            }
            Value::Object(out)
        }
        other => other,
    }
}

fn redact_json_value_compiled(val: Value, secrets: &CompiledSecrets) -> Value {
    match val {
        Value::String(s) => Value::String(secrets.redact_text(&s)),
        Value::Array(arr) => {
            Value::Array(arr.into_iter().map(|v| redact_json_value_compiled(v, secrets)).collect())
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if CREDENTIAL_FIELD_NAMES.contains(&lower.as_str()) {
                    out.insert(k, Value::String(REDACTION_CENSOR.to_string()));
                } else if lower == "creds" {
                    if let Value::Object(mut inner) = v {
                        if inner.contains_key("value") {
                            inner.insert("value".to_string(), Value::String(REDACTION_CENSOR.to_string()));
                        }
                        out.insert(k, redact_json_value_compiled(Value::Object(inner), secrets));
                    } else {
                        out.insert(k, redact_json_value_compiled(v, secrets));
                    }
                } else {
                    out.insert(k, redact_json_value_compiled(v, secrets));
                }
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// The levels of `LOG_LEVEL`. A name that is none of them hides nothing.
fn rank(level: &str) -> u8 {
    ["trace", "debug", "info", "warn", "error", "fatal", "silent"].iter().position(|name| *name == level).map_or(0, |place| place as u8 + 1)
}

#[derive(Clone)]
pub struct WorkerLogger {
    /// Lines below it are not written.
    least: u8,
    /// Who writes: the name of a field, and what is in it.
    writer: (&'static str, String),
    sink: Arc<dyn LogSink>,
    secrets: Arc<Mutex<SecretTexts>>,
}

impl WorkerLogger {
    pub fn stdout() -> Self {
        let least = std::env::var("LOG_LEVEL").map_or(0, |level| rank(level.trim()));
        Self { least, ..Self::with_sink(worker_id().to_string(), Arc::new(StdoutLogSink)) }
    }

    /// For an On-Prem Agent, whose log a customer reads: without what is only for finding mistakes.
    pub fn agent() -> Self {
        let log = Self::stdout();
        Self { least: if std::env::var("LOG_LEVEL").is_ok() { log.least } else { rank("info") }, writer: ("name", "kf-agent".to_string()), ..log }
    }

    pub fn with_sink(worker_id: String, sink: Arc<dyn LogSink>) -> Self {
        Self {
            least: 0,
            writer: ("workerId", worker_id),
            sink,
            secrets: Arc::new(Mutex::new(SecretTexts::default())),
        }
    }

    /// Create a run-scoped logger sharing the output sink and worker id,
    /// but with its own isolated secret set so one org's secrets never leak
    /// into or redact another org's logs/outputs.
    pub fn for_run(&self) -> Self {
        Self {
            least: self.least,
            writer: self.writer.clone(),
            sink: Arc::clone(&self.sink),
            secrets: Arc::new(Mutex::new(SecretTexts::default())),
        }
    }

    /// Register a plaintext secret value so every subsequent log line scrubs it.
    pub fn register_secret(&self, secret: &str) {
        if secret.is_empty() {
            return;
        }
        self.secrets.lock().expect("logger secrets lock").add_stored(secret);
    }

    pub fn register_secrets<'a>(&self, secrets: impl IntoIterator<Item = &'a str>) {
        let mut guard = self.secrets.lock().expect("logger secrets lock");
        for s in secrets {
            if !s.is_empty() {
                guard.add_stored(s);
            }
        }
    }

    /// Access the underlying shared secret set so `EngineOptions::run_secrets` can share it.
    pub fn shared_secrets(&self) -> Arc<Mutex<SecretTexts>> {
        Arc::clone(&self.secrets)
    }

    /// Briefly lock `self.secrets` to obtain an immutable lock-free matcher snapshot.
    fn secrets_snapshot(&self) -> Arc<CompiledSecrets> {
        self.secrets.lock().expect("logger secrets lock").snapshot()
    }

    /// Redact a text string using both pattern rules and all registered run secrets (lock-free).
    pub fn redact_text(&self, text: &str) -> String {
        let snap = self.secrets_snapshot();
        snap.redact_text(text)
    }

    /// Structurally redact vendor secret prefixes and registered run secrets on JSON string leaves (lock-free).
    pub fn redact_audit_value(&self, v: Value) -> Value {
        let snap = self.secrets_snapshot();
        snap.redact_audit_value(v)
    }

    /// Fields of a log line that goes somewhere else, without secrets and without what has the name of one.
    pub(crate) fn redact_fields(&self, fields: Value) -> Value {
        redact_json_value_compiled(fields, &self.secrets_snapshot())
    }

    pub fn emit(&self, level: &str, msg: &str, fields: Value) {
        if rank(level) < self.least {
            return;
        }
        let snap = self.secrets_snapshot();
        let redacted_msg = snap.redact_text(msg);
        let redacted_fields = redact_json_value_compiled(fields, &snap);

        let mut obj = match redacted_fields {
            Value::Object(m) => m,
            other => {
                let mut m = Map::new();
                m.insert("data".to_string(), other);
                m
            }
        };
        obj.insert("level".to_string(), Value::String(level.to_string()));
        obj.insert(
            "time".to_string(),
            Value::String(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
        );
        obj.insert(self.writer.0.to_string(), Value::String(self.writer.1.clone()));
        obj.insert("msg".to_string(), Value::String(redacted_msg));

        if let Ok(line) = serde_json::to_string(&Value::Object(obj)) {
            self.sink.write_line(&line);
        }
    }

    pub fn info(&self, msg: &str, fields: Value) {
        self.emit("info", msg, fields);
    }

    pub fn warn(&self, msg: &str, fields: Value) {
        self.emit("warn", msg, fields);
    }

    pub fn error(&self, msg: &str, fields: Value) {
        self.emit("error", msg, fields);
    }
}

/// 30-second window sampled error logger preventing Redis/network outages from flooding logs.
pub struct SampledErrorLogger {
    window: Duration,
    state: Mutex<HashMap<String, (Instant, u64)>>,
}

impl Default for SampledErrorLogger {
    fn default() -> Self {
        Self::new(Duration::from_secs(30))
    }
}

impl SampledErrorLogger {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            state: Mutex::new(HashMap::new()),
        }
    }

    pub fn log_warn(&self, log: &WorkerLogger, key: &str, msg: &str, mut fields: Value) {
        let now = Instant::now();
        let emit_suppressed = {
            let mut guard = self.state.lock().expect("sampled logger lock");
            match guard.get_mut(key) {
                Some((last, suppressed)) if now.duration_since(*last) < self.window => {
                    *suppressed += 1;
                    None
                }
                Some((last, suppressed)) => {
                    let prev = *suppressed;
                    *last = now;
                    *suppressed = 0;
                    Some(prev)
                }
                None => {
                    guard.insert(key.to_string(), (now, 0));
                    Some(0)
                }
            }
        };
        if let Some(suppressed) = emit_suppressed {
            if suppressed > 0 {
                if let Some(obj) = fields.as_object_mut() {
                    obj.insert("suppressed".to_string(), Value::from(suppressed));
                }
            }
            log.warn(msg, fields);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_below_the_level_are_not_written() {
        #[derive(Default)]
        struct Lines(Mutex<Vec<String>>);
        impl LogSink for Lines {
            fn write_line(&self, line: &str) {
                self.0.lock().unwrap().push(serde_json::from_str::<Value>(line).unwrap()["msg"].as_str().unwrap().to_string());
            }
        }
        for (level, expected) in [("info", "info warn error"), ("warn", "warn error"), ("silent", ""), ("nonsense", "info warn error")] {
            let lines = Arc::new(Lines::default());
            let log = WorkerLogger { least: rank(level), ..WorkerLogger::with_sink("w".into(), lines.clone()) }.for_run();
            log.info("info", Value::Null);
            log.warn("warn", Value::Null);
            log.error("error", Value::Null);
            assert_eq!(lines.0.lock().unwrap().join(" "), expected, "{level}");
        }
    }
}
