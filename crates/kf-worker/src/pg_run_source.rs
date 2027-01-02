use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use rustls::ClientConfig;
use serde_json::Value;
use tokio::sync::Mutex;
use tokio_postgres::types::Type;
use tokio_postgres::{Client, Config, NoTls};
use tokio_postgres_rustls::MakeRustlsConnect;
use url::Url;
use uuid::Uuid;

use crate::config::WorkerConfig;
use crate::run_source::{
    ClaimedRun, FinishRunResult, FlowRunRecord, RunSource, RunSourceError, SecretRefRecord,
    TerminalOutcome,
};
use crate::snapshot::{sanitize_pg_text, with_storable_text};

const DEFAULT_POOL_SIZE: usize = 10;
const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_STATEMENT_TIMEOUT_MS: u64 = 30_000;
const CLIENT_TIMEOUT_SLACK_MS: u64 = 5_000;

/// Pool, timeout, keepalive, and TLS CA configuration for `PostgresRunSource`.
/// Matches `runner/src/worker/data-source.ts` and standard Postgres / Node TLS env vars:
/// - `sslrootcert` query param on `DATABASE_URL` or `PGSSLROOTCERT` (replaces public roots)
/// - `NODE_EXTRA_CA_CERTS` (appended to the active root store)
/// - `sslmode` query param on `DATABASE_URL` or `PGSSLMODE` (default `"prefer"`)
#[derive(Debug, Clone)]
pub struct PgPoolOptions {
    pub pool_size: usize,
    pub connect_timeout: Duration,
    /// Server-side `statement_timeout` in ms (`0` disables it).
    pub statement_timeout_ms: u64,
    /// Client-side per-query deadline (slightly longer than `statement_timeout_ms`).
    pub client_query_timeout: Duration,
    pub pg_ssl_root_cert: Option<String>,
    pub node_extra_ca_certs: Option<String>,
    pub pg_ssl_mode: Option<String>,
}

impl Default for PgPoolOptions {
    fn default() -> Self {
        Self {
            pool_size: DEFAULT_POOL_SIZE,
            connect_timeout: Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS),
            statement_timeout_ms: DEFAULT_STATEMENT_TIMEOUT_MS,
            client_query_timeout: Duration::from_millis(
                DEFAULT_STATEMENT_TIMEOUT_MS + CLIENT_TIMEOUT_SLACK_MS,
            ),
            pg_ssl_root_cert: None,
            node_extra_ca_certs: None,
            pg_ssl_mode: None,
        }
    }
}

impl PgPoolOptions {
    pub fn from_env() -> Self {
        let non_empty = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let pool_size = non_empty("WORKER_DB_POOL_SIZE")
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(DEFAULT_POOL_SIZE);
        let connect_timeout_ms = non_empty("WORKER_DB_CONNECT_TIMEOUT_MS")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n >= 100)
            .unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS);
        let statement_timeout_ms = non_empty("WORKER_DB_STATEMENT_TIMEOUT_MS")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_STATEMENT_TIMEOUT_MS);
        let client_ms = if statement_timeout_ms > 0 {
            statement_timeout_ms.saturating_add(CLIENT_TIMEOUT_SLACK_MS)
        } else {
            DEFAULT_STATEMENT_TIMEOUT_MS + CLIENT_TIMEOUT_SLACK_MS
        };
        Self {
            pool_size,
            connect_timeout: Duration::from_millis(connect_timeout_ms),
            statement_timeout_ms,
            client_query_timeout: Duration::from_millis(client_ms),
            pg_ssl_root_cert: non_empty("PGSSLROOTCERT"),
            node_extra_ca_certs: non_empty("NODE_EXTRA_CA_CERTS"),
            pg_ssl_mode: non_empty("PGSSLMODE").map(|s| s.to_ascii_lowercase()),
        }
    }

    pub fn from_worker_config(cfg: &WorkerConfig) -> Self {
        let client_ms = if cfg.db_statement_timeout_ms > 0 {
            cfg.db_statement_timeout_ms
                .saturating_add(CLIENT_TIMEOUT_SLACK_MS)
        } else {
            DEFAULT_STATEMENT_TIMEOUT_MS + CLIENT_TIMEOUT_SLACK_MS
        };
        Self {
            pool_size: cfg.db_pool_size.max(1),
            connect_timeout: Duration::from_millis(cfg.db_connect_timeout_ms.max(100)),
            statement_timeout_ms: cfg.db_statement_timeout_ms,
            client_query_timeout: Duration::from_millis(client_ms),
            pg_ssl_root_cert: cfg.pg_ssl_root_cert.clone(),
            node_extra_ca_certs: cfg.node_extra_ca_certs.clone(),
            pg_ssl_mode: cfg.pg_ssl_mode.clone(),
        }
    }
}

/// Exact SQLSTATE match for `databaseIsAway` from `runner/src/worker/databaseIsAway.ts`:
/// `/^(08...|53...|57P0[1-3]|25006)$/`.
/// Explicitly excludes deadlocks (`40P01`), serialization failures (`40001`), and `55P03`.
pub fn is_away_sqlstate(code: &str) -> bool {
    code.starts_with("08")
        || code.starts_with("53")
        || matches!(code, "57P01" | "57P02" | "57P03" | "25006")
}

fn has_away_io_error_source(err: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            // `rustls` wraps permanent TLS cert/handshake failures inside `io::Error` (InvalidData).
            if io_err
                .get_ref()
                .is_some_and(|inner| inner.downcast_ref::<rustls::Error>().is_some())
            {
                return false;
            }
            use std::io::ErrorKind;
            return !matches!(
                io_err.kind(),
                ErrorKind::InvalidData | ErrorKind::InvalidInput | ErrorKind::PermissionDenied
            );
        }
        cur = e.source();
    }
    false
}

/// Classify a `tokio_postgres::Error` strictly by SQLSTATE, closed state, or `std::io::Error`
/// in the `source()` chain — zero string matching heuristics.
pub fn map_pg_err(err: tokio_postgres::Error) -> RunSourceError {
    if let Some(db) = err.as_db_error() {
        let code = db.code().code();
        if code == "KF002" {
            return RunSourceError::NotRegistered(db.message().to_string());
        }
        if is_away_sqlstate(code) {
            return RunSourceError::TransientAway(format!("SQLSTATE {code}: {}", db.message()));
        }
        return RunSourceError::Other(format!("SQLSTATE {code}: {}", db.message()));
    }
    if err.is_closed() || has_away_io_error_source(&err) {
        return RunSourceError::TransientAway(err.to_string());
    }
    RunSourceError::Other(err.to_string())
}

fn parse_uuid_opt(s: &str) -> Option<Uuid> {
    Uuid::parse_str(s.trim()).ok()
}

fn load_pem_certs(path: &str, label: &str) -> Result<Vec<CertificateDer<'static>>, RunSourceError> {
    let bytes = std::fs::read(path)
        .map_err(|e| RunSourceError::Other(format!("failed to read {label} '{path}': {e}")))?;
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(&bytes) {
        let cert = item.map_err(|e| {
            RunSourceError::Other(format!("invalid PEM certificate in {label} '{path}': {e}"))
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(RunSourceError::Other(format!(
            "{label} '{path}' contained no PEM certificates"
        )));
    }
    Ok(certs)
}

fn extract_url_ssl_params(database_url: &str) -> (String, Option<String>, Option<String>) {
    let Ok(mut url) = Url::parse(database_url) else {
        return (database_url.to_string(), None, None);
    };
    let mut sslmode = None;
    let mut sslrootcert = None;
    let mut kept: Vec<(String, String)> = Vec::new();
    let mut changed_url = false;
    for (k, v) in url.query_pairs() {
        if k.eq_ignore_ascii_case("sslmode") {
            let trimmed = v.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                sslmode = Some(trimmed.clone());
            }
            // `tokio_postgres::Config::from_str` only accepts `disable`/`prefer`/`require`;
            // map `verify-ca`/`verify-full` to `require` (rustls always verifies CA & hostname).
            let pg_mode = match trimmed.as_str() {
                "verify-ca" | "verify-full" => {
                    changed_url = true;
                    "require".to_string()
                }
                _ => v.into_owned(),
            };
            kept.push((k.into_owned(), pg_mode));
        } else if k.eq_ignore_ascii_case("sslrootcert") {
            let trimmed = v.trim().to_string();
            if !trimmed.is_empty() {
                sslrootcert = Some(trimmed);
            }
            // Strip `sslrootcert` because `tokio_postgres::Config::from_str` rejects it.
            changed_url = true;
        } else {
            kept.push((k.into_owned(), v.into_owned()));
        }
    }
    if changed_url {
        if kept.is_empty() {
            url.set_query(None);
        } else {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in kept {
                ser.append_pair(&k, &v);
            }
            url.set_query(Some(&ser.finish()));
        }
    }
    (url.to_string(), sslmode, sslrootcert)
}

fn build_tls_client_config(
    sslrootcert: Option<&str>,
    node_extra_ca_certs: Option<&str>,
) -> Result<Arc<ClientConfig>, RunSourceError> {
    let mut root_store = rustls::RootCertStore::empty();
    if let Some(path) = sslrootcert {
        for cert in load_pem_certs(path, "sslrootcert/PGSSLROOTCERT")? {
            root_store.add(cert).map_err(|e| {
                RunSourceError::Other(format!("failed to add CA cert from '{path}': {e}"))
            })?;
        }
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    if let Some(extra_path) = node_extra_ca_certs {
        for cert in load_pem_certs(extra_path, "NODE_EXTRA_CA_CERTS")? {
            root_store.add(cert).map_err(|e| {
                RunSourceError::Other(format!(
                    "failed to add extra CA cert from '{extra_path}': {e}"
                ))
            })?;
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| RunSourceError::Other(format!("rustls protocol versions: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn build_pg_config(sanitized_url: &str, opts: &PgPoolOptions) -> Result<Config, RunSourceError> {
    let mut cfg: Config = sanitized_url
        .parse()
        .map_err(|e: tokio_postgres::Error| RunSourceError::Other(e.to_string()))?;
    cfg.connect_timeout(opts.connect_timeout);
    cfg.keepalives(true);
    cfg.keepalives_idle(Duration::from_secs(30));
    cfg.keepalives_interval(Duration::from_secs(10));
    cfg.keepalives_retries(3);

    let mut server_opts = cfg.get_options().unwrap_or("").trim().to_string();
    let keepalive_opts =
        "-c tcp_keepalives_idle=30 -c tcp_keepalives_interval=10 -c tcp_keepalives_count=3";
    if !server_opts.is_empty() {
        server_opts.push(' ');
    }
    server_opts.push_str(keepalive_opts);
    if opts.statement_timeout_ms > 0 {
        server_opts.push_str(&format!(" -c statement_timeout={}", opts.statement_timeout_ms));
    }
    cfg.options(&server_opts);
    Ok(cfg)
}

/// Connections to the database of svc, with a limit for each connect and each query.
#[derive(Clone)]
pub struct PgPool {
    sanitized_url: String,
    opts: PgPoolOptions,
    tls_config: Option<Arc<ClientConfig>>,
    slots: Arc<Vec<Mutex<Option<Arc<Client>>>>>,
    /// How many calls use each slot at this moment.
    in_use: Arc<Vec<AtomicUsize>>,
}

/// A call's place on a connection, given back when the call ends or is dropped.
struct SlotUse {
    in_use: Arc<Vec<AtomicUsize>>,
    idx: usize,
}

impl Drop for SlotUse {
    fn drop(&mut self) {
        self.in_use[self.idx].fetch_sub(1, Ordering::AcqRel);
    }
}

impl PgPool {
    pub fn new(
        database_url: impl Into<String>,
        opts: PgPoolOptions,
    ) -> Result<Self, RunSourceError> {
        let raw_url = database_url.into();
        if raw_url.trim().is_empty() {
            return Err(RunSourceError::Other("DATABASE_URL is empty".to_string()));
        }
        let (sanitized_url, url_sslmode, url_sslrootcert) = extract_url_ssl_params(&raw_url);
        let _validate = build_pg_config(&sanitized_url, &opts)?;
        let sslmode = url_sslmode
            .or_else(|| opts.pg_ssl_mode.clone())
            .unwrap_or_else(|| "prefer".to_string());
        let tls_config = if sslmode == "disable" {
            None
        } else {
            let root_cert = url_sslrootcert
                .as_deref()
                .or(opts.pg_ssl_root_cert.as_deref());
            let extra_ca = opts.node_extra_ca_certs.as_deref();
            Some(build_tls_client_config(root_cert, extra_ca)?)
        };
        let pool_size = opts.pool_size.max(1);
        let mut slots = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            slots.push(Mutex::new(None));
        }
        Ok(Self {
            sanitized_url,
            opts,
            tls_config,
            slots: Arc::new(slots),
            in_use: Arc::new((0..pool_size).map(|_| AtomicUsize::new(0)).collect()),
        })
    }

    async fn connect_fresh(&self) -> Result<Arc<Client>, RunSourceError> {
        let cfg = build_pg_config(&self.sanitized_url, &self.opts)?;
        let connect_timeout = self.opts.connect_timeout;
        if let Some(ref tls_cfg) = self.tls_config {
            let tls = MakeRustlsConnect::new(tls_cfg.as_ref().clone());
            let (client, conn) = tokio::time::timeout(connect_timeout, cfg.connect(tls))
                .await
                .map_err(|_| RunSourceError::TransientAway("postgres connect timed out".to_string()))?
                .map_err(map_pg_err)?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(Arc::new(client))
        } else {
            let (client, conn) = tokio::time::timeout(connect_timeout, cfg.connect(NoTls))
                .await
                .map_err(|_| RunSourceError::TransientAway("postgres connect timed out".to_string()))?
                .map_err(map_pg_err)?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(Arc::new(client))
        }
    }

    /// The first free connection, as the pool of the Node runner does it: a connection that has been used already knows the
    /// plans of our functions, a fresh one needs milliseconds for each. With none free, the one with the fewest calls.
    fn take_slot(&self) -> SlotUse {
        loop {
            let free = self.in_use.iter().position(|n| n.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok());
            let idx = match free {
                Some(idx) => idx,
                None => {
                    let least = self.in_use.iter().map(|n| n.load(Ordering::Acquire)).enumerate().min_by_key(|(_, n)| *n);
                    let Some((idx, seen)) = least else { continue };
                    if self.in_use[idx].compare_exchange(seen, seen + 1, Ordering::AcqRel, Ordering::Acquire).is_err() {
                        continue;
                    }
                    idx
                }
            };
            return SlotUse { in_use: Arc::clone(&self.in_use), idx };
        }
    }

    async fn checkout_client(&self) -> Result<(SlotUse, Arc<Client>), RunSourceError> {
        let place = self.take_slot();
        let idx = place.idx;
        let mut slot = self.slots[idx].lock().await;
        if let Some(ref c) = *slot {
            if !c.is_closed() {
                return Ok((place, Arc::clone(c)));
            }
        }
        let fresh = self.connect_fresh().await?;
        *slot = Some(Arc::clone(&fresh));
        drop(slot);
        Ok((place, fresh))
    }

    async fn evict_slot_if_same(&self, idx: usize, bad: &Arc<Client>) {
        let mut slot = self.slots[idx].lock().await;
        if slot.as_ref().is_some_and(|c| Arc::ptr_eq(c, bad)) {
            *slot = None;
        }
    }

    pub(crate) async fn with_client<T, F, Fut>(&self, op: F) -> Result<T, RunSourceError>
    where
        F: FnOnce(Arc<Client>) -> Fut,
        Fut: Future<Output = Result<T, tokio_postgres::Error>>,
    {
        let (place, client) = self.checkout_client().await?;
        let idx = place.idx;
        match tokio::time::timeout(self.opts.client_query_timeout, op(Arc::clone(&client))).await {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(pg_err)) => {
                let mapped = map_pg_err(pg_err);
                if mapped.is_transient_away() || client.is_closed() {
                    self.evict_slot_if_same(idx, &client).await;
                }
                Err(mapped)
            }
            Err(_) => {
                self.evict_slot_if_same(idx, &client).await;
                Err(RunSourceError::TransientAway(
                    "postgres query timed out".to_string(),
                ))
            }
        }
    }

    /// Refuses a database that lacks what this version needs, and a user that may not use it. Without this the worker would claim
    /// nothing and the reaper rescue nothing, each with one SQL error after the other in the log.
    pub(crate) async fn require_functions(&self, role: &str, functions: &[&str]) -> Result<(), RunSourceError> {
        let wanted: Vec<String> = functions.iter().map(|s| (*s).to_string()).collect();
        let rows = self
            .with_client(move |client| async move {
                client
                    .query(
                        r#"SELECT p.proname AS name, p.pronargs::int AS args, current_user::text AS usr,
                                  has_schema_privilege(n.oid, 'USAGE') AND has_function_privilege(p.oid, 'EXECUTE') AS allowed
                             FROM pg_catalog.pg_proc p
                             JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                            WHERE n.nspname = 'runner_v1' AND p.proname = ANY($1::text[])"#,
                        &[&wanted],
                    )
                    .await
            })
            .await?;

        let found: Vec<(String, i32, String, bool)> = rows
            .into_iter()
            .map(|r| {
                (
                    r.get::<_, String>(0),
                    r.get::<_, i32>(1),
                    r.get::<_, String>(2),
                    r.get::<_, bool>(3),
                )
            })
            .collect();

        // register_worker has five arguments since migration PrepareRunsForWorkers.
        let missing: Vec<&str> = functions
            .iter()
            .copied()
            .filter(|name| {
                !found.iter().any(|(n, args, _, _)| {
                    n == name && (*name != "register_worker" || *args == 5)
                })
            })
            .collect();
        if !missing.is_empty() {
            return Err(RunSourceError::Other(format!(
                "The database lacks functions that this runner needs (runner_v1: {}). Run the migrations of svc first, then start the runner again.",
                missing.join(", ")
            )));
        }
        if let Some((name, _, usr, _)) = found.iter().find(|(_, _, _, allowed)| !*allowed) {
            return Err(RunSourceError::Other(format!(
                "The database user \"{usr}\" may not call runner_v1.{name}. Give it the role: GRANT {role} TO \"{usr}\"; then start the runner again."
            )));
        }
        Ok(())
    }
}

/// Postgres `RunSource` calling ONLY `runner_v1.*` functions as a member of `kf_runner`.
/// Zero table reads or writes, zero BullMQ, zero reaper logic.
#[derive(Clone)]
pub struct PostgresRunSource {
    pool: PgPool,
}

impl PostgresRunSource {
    pub fn new(database_url: impl Into<String>) -> Result<Self, RunSourceError> {
        Self::new_with_options(database_url, PgPoolOptions::from_env())
    }

    pub fn new_with_options(database_url: impl Into<String>, opts: PgPoolOptions) -> Result<Self, RunSourceError> {
        Ok(Self { pool: PgPool::new(database_url, opts)? })
    }
}

/// The 15 `runner_v1` functions required by the `kf_runner` role
/// (`runner/src/worker/runnerFunctions.ts`).
pub const KF_RUNNER_FUNCTIONS: &[&str] = &[
    "register_worker",
    "beat_worker",
    "claim_next_run",
    "claimed_run",
    "get_run_for_execution",
    "get_secret_refs",
    "get_platform_setting",
    "times_lost",
    "record_first_write",
    "record_stop",
    "heartbeat",
    "persist_vertex_config_hashes",
    "finish_run",
    "reset_for_retry",
    "give_back_run",
];

#[async_trait]
impl RunSource for PostgresRunSource {
    async fn require_functions(&self) -> Result<(), RunSourceError> {
        self.pool.require_functions("kf_runner", KF_RUNNER_FUNCTIONS).await
    }

    async fn register_worker(
        &self,
        worker_id: &str,
        tiers: &[String],
        steps: &[String],
        runner_version: Option<&str>,
        runner_instance_id: Option<&str>,
    ) -> Result<(), RunSourceError> {
        let wid = worker_id.to_string();
        let tiers_vec: Vec<String> = tiers.iter().map(|t| t.to_ascii_uppercase()).collect();
        let steps_vec = steps.to_vec();
        let ver_opt = runner_version.map(str::to_owned);
        let inst_opt = runner_instance_id.map(str::to_owned);
        self.pool.with_client(move |client| async move {
            client
                .execute(
                    "SELECT runner_v1.register_worker($1::text, $2::text[], $3::text[], $4::text, $5::text)",
                    &[&wid, &tiers_vec, &steps_vec, &ver_opt, &inst_opt],
                )
                .await
        })
        .await?;
        Ok(())
    }

    async fn beat_worker(&self, worker_id: &str) -> Result<bool, RunSourceError> {
        let wid = worker_id.to_string();
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one("SELECT runner_v1.beat_worker($1::text)", &[(&wid, Type::TEXT)])
                    .await
            })
            .await?;
        Ok(row.get::<_, bool>(0))
    }

    async fn claim_next_run(
        &self,
        worker_id: &str,
        runner_version: &str,
        runner_instance_id: &str,
        nonce: &str,
    ) -> Result<Option<ClaimedRun>, RunSourceError> {
        let nonce_uuid = parse_uuid_opt(nonce)
            .ok_or_else(|| RunSourceError::Other(format!("invalid claim nonce UUID: {nonce}")))?;
        let wid = worker_id.to_string();
        let rver = runner_version.to_string();
        let rinst = runner_instance_id.to_string();
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one(
                        "SELECT runner_v1.claim_next_run($1::text, $2::text, $3::text, $4::uuid)",
                        &[(&wid, Type::TEXT), (&rver, Type::TEXT), (&rinst, Type::TEXT), (&nonce_uuid, Type::UUID)],
                    )
                    .await
            })
            .await?;
        let val: Option<Value> = row.get(0);
        match val {
            None | Some(Value::Null) => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|e| RunSourceError::UnreadableAnswer(format!("decode claim_next_run: {e}"))),
        }
    }

    async fn claimed_run(
        &self,
        worker_id: &str,
        nonce: &str,
    ) -> Result<Option<ClaimedRun>, RunSourceError> {
        let Some(nonce_uuid) = parse_uuid_opt(nonce) else {
            return Ok(None);
        };
        let wid = worker_id.to_string();
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one(
                        "SELECT runner_v1.claimed_run($1::text, $2::uuid)",
                        &[(&wid, Type::TEXT), (&nonce_uuid, Type::UUID)],
                    )
                    .await
            })
            .await?;
        let val: Option<Value> = row.get(0);
        match val {
            None | Some(Value::Null) => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|e| RunSourceError::UnreadableAnswer(format!("decode claimed_run: {e}"))),
        }
    }

    async fn load_run(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<Option<FlowRunRecord>, RunSourceError> {
        let (Some(run_uuid), Some(nonce_uuid)) =
            (parse_uuid_opt(flow_run_id), parse_uuid_opt(enqueue_nonce))
        else {
            return Ok(None);
        };
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one(
                        "SELECT runner_v1.get_run_for_execution($1::uuid, $2::uuid)",
                        &[(&run_uuid, Type::UUID), (&nonce_uuid, Type::UUID)],
                    )
                    .await
            })
            .await?;
        let val: Option<Value> = row.get(0);
        match val {
            None | Some(Value::Null) => Ok(None),
            Some(mut v) => {
                if let Some(obj) = v.as_object_mut() {
                    if obj.get("inputs").is_some_and(Value::is_null) {
                        obj.insert("inputs".to_string(), Value::Object(serde_json::Map::new()));
                    }
                    if obj
                        .get("enqueueNonce")
                        .and_then(Value::as_str)
                        .is_none_or(str::is_empty)
                    {
                        obj.insert(
                            "enqueueNonce".to_string(),
                            Value::String(enqueue_nonce.to_string()),
                        );
                    }
                }
                serde_json::from_value(v)
                    .map(Some)
                    .map_err(|e| RunSourceError::UnreadableAnswer(format!("decode get_run_for_execution: {e}")))
            }
        }
    }

    async fn get_secret_refs(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        ref_ids: &[String],
    ) -> Result<Vec<SecretRefRecord>, RunSourceError> {
        let (Some(run_uuid), Some(nonce_uuid)) =
            (parse_uuid_opt(flow_run_id), parse_uuid_opt(enqueue_nonce))
        else {
            return Ok(Vec::new());
        };
        let ref_uuids: Vec<Uuid> = ref_ids.iter().filter_map(|s| parse_uuid_opt(s)).collect();
        if ref_uuids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed(
                        r#"SELECT "secretRefId"::text, "organizationId"::text, "isActive", "vaultPath" FROM runner_v1.get_secret_refs($1::uuid, $2::uuid, $3::uuid[])"#,
                        &[(&run_uuid, Type::UUID), (&nonce_uuid, Type::UUID), (&ref_uuids, Type::UUID_ARRAY)],
                    )
                    .await
            })
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| SecretRefRecord {
                secret_ref_id: r.get::<_, String>(0),
                organization_id: r.get::<_, String>(1),
                is_active: r.get::<_, bool>(2),
                vault_path: r.get::<_, String>(3),
            })
            .collect())
    }

    async fn get_platform_setting(&self, key: &str) -> Result<Option<String>, RunSourceError> {
        let key_s = key.to_string();
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_opt("SELECT runner_v1.get_platform_setting($1::text)", &[(&key_s, Type::TEXT)])
                    .await
            })
            .await?;
        Ok(row.and_then(|r| r.get::<_, Option<String>>(0)))
    }

    async fn times_lost(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<u32, RunSourceError> {
        let (Some(run_uuid), Some(nonce_uuid)) =
            (parse_uuid_opt(flow_run_id), parse_uuid_opt(enqueue_nonce))
        else {
            return Ok(0);
        };
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one(
                        "SELECT runner_v1.times_lost($1::uuid, $2::uuid)",
                        &[(&run_uuid, Type::UUID), (&nonce_uuid, Type::UUID)],
                    )
                    .await
            })
            .await?;
        Ok(row.get::<_, Option<i32>>(0).unwrap_or(0).max(0) as u32)
    }

    async fn record_first_write(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        harmless: bool,
    ) -> Result<bool, RunSourceError> {
        let (Some(run_uuid), Some(nonce_uuid)) =
            (parse_uuid_opt(flow_run_id), parse_uuid_opt(enqueue_nonce))
        else {
            return Ok(false);
        };
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one(
                        "SELECT runner_v1.record_first_write($1::uuid, $2::uuid, $3::boolean)",
                        &[(&run_uuid, Type::UUID), (&nonce_uuid, Type::UUID), (&harmless, Type::BOOL)],
                    )
                    .await
            })
            .await?;
        Ok(row.get::<_, bool>(0))
    }

    async fn record_stop(&self, attempts: &[(String, String)]) -> Result<u64, RunSourceError> {
        if attempts.is_empty() {
            return Ok(0);
        }
        let mut ids = Vec::with_capacity(attempts.len());
        let mut nonces = Vec::with_capacity(attempts.len());
        for (id, nonce) in attempts {
            if let (Some(u), Some(n)) = (parse_uuid_opt(id), parse_uuid_opt(nonce)) {
                ids.push(u);
                nonces.push(n);
            }
        }
        if ids.is_empty() {
            return Ok(0);
        }
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one(
                        "SELECT runner_v1.record_stop($1::uuid[], $2::uuid[])",
                        &[(&ids, Type::UUID_ARRAY), (&nonces, Type::UUID_ARRAY)],
                    )
                    .await
            })
            .await?;
        Ok(row.get::<_, i32>(0).max(0) as u64)
    }

    async fn heartbeat(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<bool, RunSourceError> {
        let (Some(run_uuid), Some(nonce_uuid)) =
            (parse_uuid_opt(flow_run_id), parse_uuid_opt(enqueue_nonce))
        else {
            return Ok(false);
        };
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one(
                        "SELECT runner_v1.heartbeat($1::uuid, $2::uuid)",
                        &[(&run_uuid, Type::UUID), (&nonce_uuid, Type::UUID)],
                    )
                    .await
            })
            .await?;
        Ok(row.get::<_, bool>(0))
    }

    async fn persist_vertex_config_hashes(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        hashes: &BTreeMap<String, String>,
    ) -> Result<bool, RunSourceError> {
        let (Some(run_uuid), Some(nonce_uuid)) =
            (parse_uuid_opt(flow_run_id), parse_uuid_opt(enqueue_nonce))
        else {
            return Ok(false);
        };
        let hashes_json = with_storable_text(
            &serde_json::to_value(hashes)
                .map_err(|e| RunSourceError::Other(format!("encode hashes: {e}")))?,
        );
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one(
                        "SELECT runner_v1.persist_vertex_config_hashes($1::uuid, $2::uuid, $3::jsonb)",
                        &[(&run_uuid, Type::UUID), (&nonce_uuid, Type::UUID), (&hashes_json, Type::JSONB)],
                    )
                    .await
            })
            .await?;
        Ok(row.get::<_, bool>(0))
    }

    async fn finish_run(
        &self,
        outcome: TerminalOutcome,
    ) -> Result<Option<FinishRunResult>, RunSourceError> {
        let (Some(run_uuid), Some(nonce_uuid)) = (
            parse_uuid_opt(&outcome.flow_run_id),
            parse_uuid_opt(&outcome.enqueue_nonce),
        ) else {
            return Ok(None);
        };
        let err_json: Option<Value> = match outcome.error {
            Some(ref e) => Some(with_storable_text(
                &serde_json::to_value(e)
                    .map_err(|err| RunSourceError::Other(format!("encode error: {err}")))?,
            )),
            None => None,
        };
        let ended_ms_ago = outcome.ended_ms_ago.min(i64::MAX as u64) as i64;
        let status = sanitize_pg_text(&outcome.status);
        let result = outcome.result.as_ref().map(with_storable_text);
        let had_payload = result.is_some() || err_json.is_some();
        let status_c = status.clone();
        let first = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one(
                        "SELECT runner_v1.finish_run($1::uuid, $2::uuid, $3::text, $4::jsonb, $5::jsonb, $6::bigint)",
                        &[(&run_uuid, Type::UUID), (&nonce_uuid, Type::UUID), (&status_c, Type::TEXT), (&result, Type::JSONB), (&err_json, Type::JSONB), (&ended_ms_ago, Type::INT8)],
                    )
                    .await
            })
            .await;
        let row = match first {
            Ok(r) => r,
            Err(err) if !err.is_transient_away() && had_payload => {
                let compact_msg = sanitize_pg_text(&format!(
                    "result/error dropped on terminal write: {err}"
                ))
                .chars()
                .take(300)
                .collect::<String>();
                let fallback_err: Option<Value> = Some(serde_json::json!({
                    "type": "PersistError",
                    "message": compact_msg,
                }));
                let empty_result: Option<Value> = None;
                let ended_ms_ago_fb = outcome.ended_ms_ago.min(i64::MAX as u64) as i64;
                self.pool.with_client(move |client| async move {
                    client
                        .query_typed_one(
                            "SELECT runner_v1.finish_run($1::uuid, $2::uuid, $3::text, $4::jsonb, $5::jsonb, $6::bigint)",
                            &[(&run_uuid, Type::UUID), (&nonce_uuid, Type::UUID), (&status, Type::TEXT), (&empty_result, Type::JSONB), (&fallback_err, Type::JSONB), (&ended_ms_ago_fb, Type::INT8)],
                        )
                        .await
                })
                .await?
            }
            Err(err) => return Err(err),
        };
        let val: Option<Value> = row.get(0);
        match val {
            None | Some(Value::Null) => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|e| RunSourceError::UnreadableAnswer(format!("decode finish_run: {e}"))),
        }
    }

    async fn reset_for_retry(
        &self,
        flow_run_id: &str,
        expected_nonce: &str,
        seed_outputs: Option<Value>,
        retry_after_ms: u64,
        kept_compute_ms: u64,
    ) -> Result<Option<u32>, RunSourceError> {
        let (Some(run_uuid), Some(nonce_uuid)) =
            (parse_uuid_opt(flow_run_id), parse_uuid_opt(expected_nonce))
        else {
            return Ok(None);
        };
        let retry_ms = retry_after_ms.min(i64::MAX as u64) as i64;
        let kept_ms = kept_compute_ms.min(i64::MAX as u64) as i64;
        let seed_outputs = seed_outputs.as_ref().map(with_storable_text);
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one(
                        "SELECT runner_v1.reset_for_retry($1::uuid, $2::uuid, $3::jsonb, $4::bigint, $5::bigint)",
                        &[(&run_uuid, Type::UUID), (&nonce_uuid, Type::UUID), (&seed_outputs, Type::JSONB), (&retry_ms, Type::INT8), (&kept_ms, Type::INT8)],
                    )
                    .await
            })
            .await?;
        Ok(row.get::<_, Option<i32>>(0).map(|n| n.max(0) as u32))
    }

    async fn give_back_run(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        as_new_attempt: bool,
    ) -> Result<bool, RunSourceError> {
        let (Some(run_uuid), Some(nonce_uuid)) =
            (parse_uuid_opt(flow_run_id), parse_uuid_opt(enqueue_nonce))
        else {
            return Ok(false);
        };
        let row = self
            .pool
            .with_client(move |client| async move {
                client
                    .query_typed_one(
                        "SELECT runner_v1.give_back_run($1::uuid, $2::uuid, $3::boolean)",
                        &[(&run_uuid, Type::UUID), (&nonce_uuid, Type::UUID), (&as_new_attempt, Type::BOOL)],
                    )
                    .await
            })
            .await?;
        Ok(row.get::<_, bool>(0))
    }
}
