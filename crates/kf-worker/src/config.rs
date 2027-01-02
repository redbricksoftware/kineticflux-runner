use std::env;

use crate::fallback::FallbackRetry;
use thiserror::Error;
use url::Url;

use crate::logging::WorkerLogger;

/// Maximum seconds allowed for bounded duration env vars (24h).
pub const MAX_ENV_SECONDS: i64 = 86_400;

pub const DEFAULT_WORKER_CONCURRENCY: usize = 4;
pub const DEFAULT_HEARTBEAT_INTERVAL_S: i64 = 15;
pub const DEFAULT_MAX_RUN_TIMEOUT_S: i64 = 3_600;
pub const DEFAULT_RETRY_JITTER_RATIO: f64 = 0.1;
pub const DEFAULT_ABORT_GRACE_MS: u64 = 5_000;
pub const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_S: i64 = 25;
pub const DEFAULT_RUN_EVENTS_STREAM_MAXLEN: u64 = 100_000;
pub const DEFAULT_LLM_BREAKER_THRESHOLD: u64 = 5;
pub const DEFAULT_LLM_BREAKER_WINDOW_SEC: u64 = 60;
pub const DEFAULT_LLM_BREAKER_COOLDOWN_SEC: u64 = 120;
pub const DEFAULT_REDIS_COMMAND_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_TERMINAL_FALLBACK_DIR: &str = "/tmp/kf-terminal-fallback";
pub const DEFAULT_ARTIFACT_FALLBACK_DIR: &str = "/tmp/kf-artifact-fallback";
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 200;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required env var {0}")]
    MissingEnv(&'static str),
    #[error("env {name}='{raw}' must be an integer in [{min}, {max}]")]
    InvalidBoundedInt {
        name: &'static str,
        raw: String,
        min: i64,
        max: i64,
    },
    #[error("env {name}='{raw}' must be a finite number in [{min}, {max}]")]
    InvalidBoundedFloat {
        name: &'static str,
        raw: String,
        min: f64,
        max: f64,
    },
    #[error("env WORKER_HEALTH_PORT='{0}' is not a valid port")]
    InvalidHealthPort(String),
    #[error("env {name}='{raw}' must be true or false")]
    InvalidSwitch { name: &'static str, raw: String },
    #[error("{0}")]
    UnsafeConfig(String),
}

/// What only the reaper goes by (`ReaperConfig` in `config.ts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaperSettings {
    pub interval_s: u64,
    /// After how long without a sign of life a worker counts as lost.
    pub stale_after_s: u64,
    /// After how long a run that no living worker can start is reported.
    pub unserviceable_after_s: u64,
    pub health_key_prefix: String,
}

#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub database_url: Option<String>,
    pub redis_url: String,
    pub health_redis_url: String,
    pub stream_redis_url: String,
    pub svc_internal_url: Option<String>,
    pub svc_internal_token: Option<String>,
    pub concurrency: usize,
    pub heartbeat_interval_s: u64,
    pub max_run_timeout_s: u64,
    pub retry_jitter_ratio: f64,
    pub abort_grace_ms: u64,
    pub shutdown_drain_timeout_ms: u64,
    pub health_port: Option<u16>,
    pub run_events_stream_maxlen: u64,
    pub llm_breaker_threshold: u64,
    pub llm_breaker_window_sec: u64,
    pub llm_breaker_cooldown_sec: u64,
    pub redis_command_timeout_ms: u64,
    pub terminal_fallback_dir: String,
    pub artifact_fallback_dir: String,
    pub terminal_retry: FallbackRetry,
    pub artifact_retry: FallbackRetry,
    pub poll_interval_ms: u64,
    pub run_events_stream_key: String,
    pub cancel_request_key_prefix: String,
    pub worker_health_key_prefix: String,
    pub llm_breaker_key_prefix: String,
    pub allow_insecure_http: bool,
    pub allow_private_ips: bool,
    pub extra_ca_cert_der: Option<Vec<u8>>,
    pub tiers: Vec<String>,
    pub worker_beat_interval_ms: u64,
    pub claim_still_on_its_way_ms: u64,
    pub claim_last_answer_ms: u64,
    pub db_pool_size: usize,
    pub db_connect_timeout_ms: u64,
    pub db_statement_timeout_ms: u64,
    pub pg_ssl_root_cert: Option<String>,
    pub node_extra_ca_certs: Option<String>,
    pub pg_ssl_mode: Option<String>,
    /// This worker does the work of the reaper, too.
    pub with_reaper: bool,
    /// Also serve what `probe` and `triggers` serve.
    pub with_probe: bool,
    pub with_triggers: bool,
    pub reaper: ReaperSettings,
}

/// Strict bounded integer env-var parser matching `runner/src/worker/readBoundedIntEnv.ts`.
pub fn read_bounded_int_env_with(
    name: &'static str,
    default: i64,
    min: i64,
    max: i64,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<i64, ConfigError> {
    let Some(raw) = lookup(name) else {
        return Ok(default);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    let parsed = trimmed.parse::<i64>().map_err(|_| ConfigError::InvalidBoundedInt {
        name,
        raw: raw.clone(),
        min,
        max,
    })?;
    if parsed < min || parsed > max {
        return Err(ConfigError::InvalidBoundedInt {
            name,
            raw,
            min,
            max,
        });
    }
    Ok(parsed)
}

/// `names`: interval, days until a file is old, first and longest wait, and failures until a file is put aside.
fn read_fallback_retry(names: [&'static str; 5], lookup: impl Fn(&str) -> Option<String>) -> Result<FallbackRetry, ConfigError> {
    let default = FallbackRetry::default();
    let number = |name, default: u64, max| read_bounded_int_env_with(name, default as i64, 1, max, &lookup).map(|n| n as u64);
    Ok(FallbackRetry {
        interval_ms: number(names[0], default.interval_ms / 1000, MAX_ENV_SECONDS)? * 1000,
        stale_after_ms: number(names[1], default.stale_after_ms / 86_400_000, 365)? * 86_400_000,
        base_ms: number(names[2], default.base_ms / 1000, MAX_ENV_SECONDS)? * 1000,
        cap_ms: number(names[3], default.cap_ms / 1000, MAX_ENV_SECONDS)? * 1000,
        quarantine_after: number(names[4], u64::from(default.quarantine_after), 1_000)? as u32,
    })
}

pub fn read_bounded_int_env(
    name: &'static str,
    default: i64,
    min: i64,
    max: i64,
) -> Result<i64, ConfigError> {
    read_bounded_int_env_with(name, default, min, max, |k| env::var(k).ok())
}

fn read_bounded_float_env_with(
    name: &'static str,
    default: f64,
    min: f64,
    max: f64,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<f64, ConfigError> {
    let Some(raw) = lookup(name) else {
        return Ok(default);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    let parsed = trimmed.parse::<f64>().map_err(|_| ConfigError::InvalidBoundedFloat {
        name,
        raw: raw.clone(),
        min,
        max,
    })?;
    if !parsed.is_finite() || parsed < min || parsed > max {
        return Err(ConfigError::InvalidBoundedFloat {
            name,
            raw,
            min,
            max,
        });
    }
    Ok(parsed)
}

/// Fail-safe allowlist matching `runner/src/shared/isDeployedEnv.ts`:
/// returns `false` only when `NODE_ENV` or `KF_ENV` is explicitly `"development"` or `"test"`.
pub fn is_deployed_env_with(lookup: impl Fn(&str) -> Option<String>) -> bool {
    let check = |key: &str| {
        lookup(key)
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty())
    };
    if let Some(v) = check("KF_ENV") {
        return v != "development" && v != "test";
    }
    if let Some(v) = check("NODE_ENV") {
        return v != "development" && v != "test";
    }
    true
}

pub fn is_deployed_env() -> bool {
    is_deployed_env_with(|k| env::var(k).ok())
}

/// Boot-time assertion: refuse to start if `SVC_INTERNAL_URL` is plain HTTP to a
/// non-loopback host. The `SVC_INTERNAL_TOKEN` rides every runner->svc `/internal/*`
/// call, so plaintext HTTP would expose it to network eavesdropping in ANY
/// environment — not just production. (audit: runner-runtime-findings.md MEDIUM-5)
pub fn assert_safe_svc_internal_url(url: &str) -> Result<(), ConfigError> {
    assert_safe_svc_internal_url_with(url, |name| env::var(name).ok())
}

/// `INTERNAL_HTTP_HOSTS`: the services of a private container network that may be called over plain http, separated by
/// commas, as in svc. Names without a dot only, as containers have: no address of another network and no public name
/// can get in by mistake.
fn internal_http_hosts(lookup: impl Fn(&str) -> Option<String>) -> Result<Vec<String>, ConfigError> {
    let text = lookup("INTERNAL_HTTP_HOSTS").unwrap_or_default().to_ascii_lowercase();
    let names: Vec<String> = text.split(',').map(str::trim).filter(|name| !name.is_empty()).map(str::to_string).collect();
    let is_container = |name: &String| {
        let inside = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        let edge = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
        // `2130706433` and `0x7f000001` are ways to write an IP address.
        let number = name.bytes().all(|b| b.is_ascii_digit()) || name.strip_prefix("0x").is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_hexdigit()));
        name.chars().all(inside) && edge(name.chars().next()) && edge(name.chars().last()) && !number
    };
    match names.iter().find(|name| !is_container(name)) {
        Some(name) => Err(ConfigError::UnsafeConfig(format!(
            "INTERNAL_HTTP_HOSTS takes names of containers, such as svc, and \"{name}\" is none. Use https:// for everything else."
        ))),
        None => Ok(names),
    }
}

fn assert_safe_svc_internal_url_with(url: &str, lookup: impl Fn(&str) -> Option<String>) -> Result<(), ConfigError> {
    let containers = internal_http_hosts(lookup)?;
    let parsed = Url::parse(url).map_err(|_| {
        ConfigError::UnsafeConfig(format!(
            "Refusing to boot: SVC_INTERNAL_URL is not a valid URL ({url})."
        ))
    })?;
    if parsed.scheme() == "https" {
        return Ok(());
    }
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let is_loopback =
        host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]";
    if parsed.scheme() == "http" && (is_loopback || containers.contains(&host)) {
        return Ok(());
    }
    Err(ConfigError::UnsafeConfig(format!(
        "Refusing to boot: SVC_INTERNAL_URL is HTTP to a non-loopback host ({url}). \
         The SVC_INTERNAL_TOKEN would be transmitted in plaintext. Use an https:// URL; behind a service mesh, too. \
         For a container in the same private network, name it in INTERNAL_HTTP_HOSTS."
    )))
}

/// Boot-time assertion matching `runner/src/worker/svc-internal-url-check.ts`.
pub fn assert_svc_internal_config_with(
    log: Option<&WorkerLogger>,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<(), ConfigError> {
    let is_deployed = is_deployed_env_with(&lookup);
    if is_deployed && lookup("KINETICFLUX_ALLOW_LOOPBACK_S3").as_deref() == Some("1") {
        return Err(ConfigError::UnsafeConfig(
            "FATAL: KINETICFLUX_ALLOW_LOOPBACK_S3 must not be set in a deployed environment (it is only for tests)"
                .to_string(),
        ));
    }
    let svc_url = lookup("SVC_INTERNAL_URL").filter(|s| !s.trim().is_empty());
    let svc_token = lookup("SVC_INTERNAL_TOKEN").filter(|s| !s.trim().is_empty());
    if let Some(ref u) = svc_url {
        assert_safe_svc_internal_url_with(u, &lookup)?;
    }
    if is_deployed {
        if svc_token.is_none() {
            return Err(ConfigError::UnsafeConfig(
                "FATAL: runner SVC_INTERNAL_TOKEN must be set in deployed environments".to_string(),
            ));
        }
        if svc_url.is_none() {
            return Err(ConfigError::UnsafeConfig(
                "FATAL: runner SVC_INTERNAL_URL must be set in deployed environments".to_string(),
            ));
        }
    } else {
        if svc_token.is_none() {
            if let Some(l) = log {
                l.warn(
                    "SVC_INTERNAL_TOKEN is not set; runner→svc /internal/* calls will fail (set it in dev or ignore for pure-local runs)",
                    serde_json::json!({}),
                );
            }
        }
        if svc_url.is_none() {
            if let Some(l) = log {
                l.warn(
                    "SVC_INTERNAL_URL is not set; runner→svc /internal/* calls will fail",
                    serde_json::json!({}),
                );
            }
        }
    }
    Ok(())
}

pub fn assert_svc_internal_config(log: Option<&WorkerLogger>) -> Result<(), ConfigError> {
    assert_svc_internal_config_with(log, |k| env::var(k).ok())
}

pub fn resolve_worker_health_port_with(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<u16>, ConfigError> {
    let Some(raw) = lookup("WORKER_HEALTH_PORT") else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let port = trimmed
        .parse::<u16>()
        .map_err(|_| ConfigError::InvalidHealthPort(raw))?;
    Ok(Some(port))
}

/// For a switch where a slip of the pen must not pass for "off".
fn read_switch_with(name: &'static str, lookup: impl Fn(&str) -> Option<String>) -> Result<bool, ConfigError> {
    let raw = lookup(name).unwrap_or_default();
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "" | "false" | "0" => Ok(false),
        _ => Err(ConfigError::InvalidSwitch { name, raw }),
    }
}

pub(crate) fn is_truthy_env(v: Option<String>) -> bool {
    matches!(
        v.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1") | Some("true")
    )
}

impl WorkerConfig {
    /// Load config using the provided env lookup closure (no silent default to `localhost:6379`).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let redis_url = lookup("REDIS_URL")
            .filter(|s| !s.trim().is_empty())
            .ok_or(ConfigError::MissingEnv("REDIS_URL"))?;
        let health_redis_url = lookup("HEALTH_REDIS_URL")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| redis_url.clone());
        let stream_redis_url = lookup("STREAM_REDIS_URL")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| redis_url.clone());

        let svc_internal_url = lookup("SVC_INTERNAL_URL").filter(|s| !s.trim().is_empty());
        if let Some(ref u) = svc_internal_url {
            assert_safe_svc_internal_url_with(u, &lookup)?;
        }
        let svc_internal_token = lookup("SVC_INTERNAL_TOKEN").filter(|s| !s.trim().is_empty());

        let concurrency =
            read_bounded_int_env_with("WORKER_CONCURRENCY", DEFAULT_WORKER_CONCURRENCY as i64, 1, 256, &lookup)?
                as usize;
        let heartbeat_interval_s = read_bounded_int_env_with(
            "WORKER_HEARTBEAT_INTERVAL_S",
            DEFAULT_HEARTBEAT_INTERVAL_S,
            1,
            MAX_ENV_SECONDS,
            &lookup,
        )? as u64;
        let max_run_timeout_s = read_bounded_int_env_with(
            "WORKER_MAX_RUN_TIMEOUT_S",
            DEFAULT_MAX_RUN_TIMEOUT_S,
            1,
            MAX_ENV_SECONDS,
            &lookup,
        )? as u64;
        let retry_jitter_ratio = read_bounded_float_env_with(
            "WORKER_RETRY_JITTER_RATIO",
            DEFAULT_RETRY_JITTER_RATIO,
            0.0,
            1.0,
            &lookup,
        )?;
        let abort_grace_ms = read_bounded_int_env_with(
            "WORKER_ABORT_GRACE_MS",
            DEFAULT_ABORT_GRACE_MS as i64,
            0,
            300_000,
            &lookup,
        )? as u64;
        let shutdown_drain_timeout_s = read_bounded_int_env_with(
            "WORKER_SHUTDOWN_DRAIN_TIMEOUT_S",
            DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_S,
            1,
            MAX_ENV_SECONDS,
            &lookup,
        )? as u64;
        // Preserve explicit `GRACEFUL_SHUTDOWN_TIMEOUT_MS=0`!
        let shutdown_drain_timeout_ms = match lookup("GRACEFUL_SHUTDOWN_TIMEOUT_MS") {
            Some(ref raw) if !raw.trim().is_empty() => read_bounded_int_env_with(
                "GRACEFUL_SHUTDOWN_TIMEOUT_MS",
                (shutdown_drain_timeout_s * 1000) as i64,
                0,
                MAX_ENV_SECONDS * 1000,
                &lookup,
            )? as u64,
            _ => shutdown_drain_timeout_s * 1000,
        };
        let health_port = resolve_worker_health_port_with(&lookup)?;
        let run_events_stream_maxlen = read_bounded_int_env_with(
            "RUN_EVENTS_STREAM_MAXLEN",
            DEFAULT_RUN_EVENTS_STREAM_MAXLEN as i64,
            100,
            100_000_000,
            &lookup,
        )? as u64;
        let llm_breaker_threshold = read_bounded_int_env_with(
            "LLM_BREAKER_THRESHOLD",
            DEFAULT_LLM_BREAKER_THRESHOLD as i64,
            1,
            10_000,
            &lookup,
        )? as u64;
        let llm_breaker_window_sec = read_bounded_int_env_with(
            "LLM_BREAKER_WINDOW_SEC",
            DEFAULT_LLM_BREAKER_WINDOW_SEC as i64,
            1,
            MAX_ENV_SECONDS,
            &lookup,
        )? as u64;
        let llm_breaker_cooldown_sec = read_bounded_int_env_with(
            "LLM_BREAKER_COOLDOWN_SEC",
            DEFAULT_LLM_BREAKER_COOLDOWN_SEC as i64,
            1,
            MAX_ENV_SECONDS,
            &lookup,
        )? as u64;
        let redis_command_timeout_ms = read_bounded_int_env_with(
            "REDIS_COMMAND_TIMEOUT_MS",
            DEFAULT_REDIS_COMMAND_TIMEOUT_MS as i64,
            0,
            MAX_ENV_SECONDS * 1000,
            &lookup,
        )? as u64;
        let terminal_fallback_dir = lookup("TERMINAL_FALLBACK_DIR")
            .or_else(|| lookup("KF_TERMINAL_FALLBACK_DIR"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TERMINAL_FALLBACK_DIR.to_string());
        let artifact_fallback_dir = lookup("ARTIFACT_FALLBACK_DIR")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_ARTIFACT_FALLBACK_DIR.to_string());
        let poll_interval_ms = read_bounded_int_env_with(
            "WORKER_POLL_INTERVAL_MS",
            DEFAULT_POLL_INTERVAL_MS as i64,
            10,
            60_000,
            &lookup,
        )? as u64;

        let run_events_stream_key = kf_wire::resolve_redis_key("RUN_EVENTS_STREAM_KEY", &lookup)
            .unwrap_or_else(|_| kf_wire::RUN_EVENTS_STREAM_KEY.to_string());
        let cancel_request_key_prefix =
            kf_wire::resolve_redis_key("RUN_CANCEL_REQUEST_KEY_PREFIX", &lookup)
                .unwrap_or_else(|_| kf_wire::RUN_CANCEL_REQUEST_KEY_PREFIX.to_string());
        let worker_health_key_prefix =
            kf_wire::resolve_redis_key("WORKER_HEALTH_KEY_PREFIX", &lookup)
                .unwrap_or_else(|_| kf_wire::WORKER_HEALTH_KEY_PREFIX.to_string());
        let llm_breaker_key_prefix = kf_wire::resolve_redis_key("LLM_BREAKER_KEY_PREFIX", &lookup)
            .unwrap_or_else(|_| kf_wire::LLM_BREAKER_KEY_PREFIX.to_string());

        let database_url = lookup("DATABASE_URL")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let tiers = lookup("WORKER_TIERS")
            .map(|s| {
                s.split(',')
                    .map(|t| t.trim().to_ascii_uppercase())
                    .filter(|t| !t.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["HIGH".to_string(), "DEFAULT".to_string(), "LOW".to_string()]);

        let worker_beat_interval_ms = read_bounded_int_env_with(
            "WORKER_BEAT_INTERVAL_MS",
            10_000,
            10,
            60_000,
            &lookup,
        )? as u64;
        let claim_still_on_its_way_ms = read_bounded_int_env_with(
            "WORKER_CLAIM_STILL_ON_ITS_WAY_MS",
            3_000,
            0,
            60_000,
            &lookup,
        )? as u64;
        let claim_last_answer_ms = read_bounded_int_env_with(
            "WORKER_CLAIM_LAST_ANSWER_MS",
            5_000,
            10,
            60_000,
            &lookup,
        )? as u64;
        let db_pool_size = read_bounded_int_env_with(
            "WORKER_DB_POOL_SIZE",
            10,
            1,
            100,
            &lookup,
        )? as usize;
        let terminal_retry = read_fallback_retry(
            ["TERMINAL_RETRY_INTERVAL_S", "TERMINAL_RETRY_STALE_AFTER_DAYS", "TERMINAL_RETRY_BACKOFF_BASE_S", "TERMINAL_RETRY_BACKOFF_CAP_S", "TERMINAL_RETRY_UNLINK_QUARANTINE_THRESHOLD"],
            &lookup,
        )?;
        let artifact_retry = read_fallback_retry(
            ["ARTIFACT_RETRY_INTERVAL_S", "ARTIFACT_RETRY_STALE_AFTER_DAYS", "ARTIFACT_RETRY_BACKOFF_BASE_S", "ARTIFACT_RETRY_BACKOFF_CAP_S", "ARTIFACT_RETRY_UNLINK_QUARANTINE_THRESHOLD"],
            &lookup,
        )?;
        let db_connect_timeout_ms = read_bounded_int_env_with(
            "WORKER_DB_CONNECT_TIMEOUT_MS",
            10_000,
            100,
            120_000,
            &lookup,
        )? as u64;
        let db_statement_timeout_ms = read_bounded_int_env_with(
            "WORKER_DB_STATEMENT_TIMEOUT_MS",
            30_000,
            0,
            600_000,
            &lookup,
        )? as u64;
        let pg_ssl_root_cert = lookup("PGSSLROOTCERT")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let extra_ca_cert_der = extra_ca_from_env(&lookup)?;
        let pg_ssl_mode = lookup("PGSSLMODE")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let seconds = |name, default| read_bounded_int_env_with(name, default, 1, MAX_ENV_SECONDS, &lookup).map(|n| n as u64);
        let reaper = ReaperSettings {
            interval_s: seconds("WORKER_REAPER_INTERVAL_S", 60)?,
            stale_after_s: seconds("WORKER_REAPER_STALE_AFTER_S", 60)?,
            unserviceable_after_s: seconds("WORKER_REAPER_UNSERVICEABLE_AFTER_S", 120)?,
            health_key_prefix: kf_wire::resolve_redis_key("REAPER_HEALTH_KEY_PREFIX", &lookup)
                .unwrap_or_else(|_| kf_wire::REAPER_HEALTH_KEY_PREFIX.to_string()),
        };

        Ok(Self {
            database_url,
            redis_url,
            health_redis_url,
            stream_redis_url,
            svc_internal_url,
            svc_internal_token,
            concurrency,
            heartbeat_interval_s,
            max_run_timeout_s,
            retry_jitter_ratio,
            abort_grace_ms,
            shutdown_drain_timeout_ms,
            health_port,
            run_events_stream_maxlen,
            llm_breaker_threshold,
            llm_breaker_window_sec,
            llm_breaker_cooldown_sec,
            redis_command_timeout_ms,
            terminal_fallback_dir,
            artifact_fallback_dir,
            terminal_retry,
            artifact_retry,
            poll_interval_ms,
            run_events_stream_key,
            cancel_request_key_prefix,
            worker_health_key_prefix,
            llm_breaker_key_prefix,
            allow_insecure_http: is_truthy_env(lookup("KINETICFLUX_ALLOW_INSECURE_HTTP")),
            allow_private_ips: is_truthy_env(lookup("KINETICFLUX_ALLOW_PRIVATE_IPS")),
            extra_ca_cert_der,
            tiers,
            worker_beat_interval_ms,
            claim_still_on_its_way_ms,
            claim_last_answer_ms,
            db_pool_size,
            db_connect_timeout_ms,
            db_statement_timeout_ms,
            pg_ssl_root_cert,
            node_extra_ca_certs: lookup("NODE_EXTRA_CA_CERTS").map(|path| path.trim().to_string()).filter(|path| !path.is_empty()),
            pg_ssl_mode,
            with_reaper: read_switch_with("WORKER_WITH_REAPER", &lookup)?,
            with_probe: read_switch_with("WORKER_WITH_PROBE", &lookup)?,
            with_triggers: read_switch_with("WORKER_WITH_TRIGGERS", &lookup)?,
            reaper,
        })
    }

    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| env::var(k).ok())
    }
}

/// Reads and validates a `NODE_EXTRA_CA_CERTS` PEM bundle file.
/// Fails startup if the file cannot be read, is invalid PEM, or holds zero certificates (Job 31.9).
/// The certificate authorities of `NODE_EXTRA_CA_CERTS`, which count beside the usual ones.
pub(crate) fn extra_ca_from_env(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Vec<u8>>, ConfigError> {
    let path = lookup("NODE_EXTRA_CA_CERTS").map(|path| path.trim().to_string()).filter(|path| !path.is_empty());
    path.map(|path| load_extra_ca_pem_file(&path)).transpose()
}

pub fn load_extra_ca_pem_file(path: &str) -> Result<Vec<u8>, ConfigError> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let bytes = std::fs::read(path).map_err(|e| {
        ConfigError::UnsafeConfig(format!("failed to read NODE_EXTRA_CA_CERTS '{path}': {e}"))
    })?;
    let mut count = 0usize;
    for item in CertificateDer::pem_slice_iter(&bytes) {
        item.map_err(|e| {
            ConfigError::UnsafeConfig(format!(
                "invalid PEM certificate in NODE_EXTRA_CA_CERTS '{path}': {e}"
            ))
        })?;
        count += 1;
    }
    if count == 0 {
        return Err(ConfigError::UnsafeConfig(format!(
            "NODE_EXTRA_CA_CERTS '{path}' contained no PEM certificates"
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_only_to_this_machine_and_to_named_containers() {
        let check = |url: &str, hosts: Option<&str>| assert_safe_svc_internal_url_with(url, |_| hosts.map(str::to_string)).map_err(|e| e.to_string());
        assert!(check("http://svc:3000", None).unwrap_err().contains("INTERNAL_HTTP_HOSTS"));
        assert_eq!(check("http://svc:3000", Some(" web, SVC ,")), Ok(()));
        assert_eq!(check("http://localhost:3000", Some("")), Ok(()));
        for other in ["http://svc.example.com", "http://svc2:3000", "http://10.0.0.1", "ftp://svc"] {
            assert!(check(other, Some("svc")).is_err(), "{other}");
        }
        for no_container in ["svc.example.com", "10.0.0.1", "2130706433", "0x7f000001", "*", "svc:3000", "-svc", "svc,a b"] {
            assert!(check("https://svc.example.com", Some(no_container)).unwrap_err().contains("names of containers"), "{no_container}");
        }
    }

    #[test]
    fn settings_of_the_reaper() {
        let with = |name: &'static str, value: &'static str| WorkerConfig::from_lookup(move |asked| match asked {
            "REDIS_URL" => Some("redis://127.0.0.1:1".to_string()),
            _ => (asked == name).then(|| value.to_string()),
        });
        let config = with("", "").unwrap();
        assert!(!config.with_reaper && !config.with_probe && !config.with_triggers);
        assert_eq!(config.reaper, ReaperSettings { interval_s: 60, stale_after_s: 60, unserviceable_after_s: 120, health_key_prefix: "kf:health:reaper".into() });
        assert_eq!(with("WORKER_REAPER_STALE_AFTER_S", "90").unwrap().reaper.stale_after_s, 90);
        for (text, on) in [("true", true), ("1", true), (" TRUE ", true), ("false", false), ("0", false), ("", false)] {
            assert_eq!(with("WORKER_WITH_REAPER", text).unwrap().with_reaper, on, "{text}");
        }
        assert_eq!(with("WORKER_WITH_REAPER", "yes").unwrap_err().to_string(), "env WORKER_WITH_REAPER='yes' must be true or false");
        for (name, value) in [("WORKER_REAPER_INTERVAL_S", "0"), ("WORKER_REAPER_STALE_AFTER_S", "-5"), ("WORKER_REAPER_UNSERVICEABLE_AFTER_S", "soon")] {
            assert!(with(name, value).is_err(), "{name}={value}");
        }
    }

    #[test]
    fn when_saved_events_go_out_again() {
        let with = |pairs: &'static [(&str, &str)]| WorkerConfig::from_lookup(move |name| pairs.iter().chain(&[("REDIS_URL", "redis://127.0.0.1:1")]).find(|(known, _)| *known == name).map(|(_, value)| value.to_string()));
        let config = with(&[]).unwrap();
        assert_eq!((config.terminal_retry, config.artifact_retry), (FallbackRetry::default(), FallbackRetry::default()));
        let config = with(&[("TERMINAL_RETRY_INTERVAL_S", "60"), ("TERMINAL_RETRY_STALE_AFTER_DAYS", "2"), ("ARTIFACT_RETRY_BACKOFF_BASE_S", "30"), ("ARTIFACT_RETRY_BACKOFF_CAP_S", "1800"), ("ARTIFACT_RETRY_UNLINK_QUARANTINE_THRESHOLD", "9")]).unwrap();
        assert_eq!(config.terminal_retry, FallbackRetry { interval_ms: 60_000, stale_after_ms: 172_800_000, ..Default::default() });
        assert_eq!(config.artifact_retry, FallbackRetry { base_ms: 30_000, cap_ms: 1_800_000, quarantine_after: 9, ..Default::default() });
        assert!(with(&[("TERMINAL_RETRY_INTERVAL_S", "0")]).is_err());
    }
}
