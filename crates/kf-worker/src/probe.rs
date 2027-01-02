//! Standalone HTTP credential-test server (`kf-worker probe`).
//!
//! Direct port of `runner/src/probe/probeServer.ts`, `probeAuth.ts`,
//! `probeLimiter.ts`, and `runner/src/shared/internalRequestVerifier.ts`.
//!
//! - No database and no Redis connection.
//! - Refuses to start without `PROBE_INTERNAL_TOKEN` (never falls back to
//!   `SVC_INTERNAL_TOKEN`).
//! - Submitted credential `fields` are NEVER logged, echoed into responses, or
//!   placed in URLs.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::FutureExt;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::CONTENT_LENGTH;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Map, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::logging::WorkerLogger;
use crate::probe_adapters::{
    check_ssrf_gate, dispatch_vendor, is_known_probe_vendor, is_non_testable_vendor,
    AdapterDispatch, CustomProbeAdapter, ProbeAdapterResult, ProbeAdapterRuntime,
};
use kf_engine::telemetry;
use crate::internal_http::{json_response, load_auth_config, positive_env};
pub use crate::internal_http::{AuthConfig as ProbeAuthConfig, AuthResult as ProbeAuthResult, AuthVerifier as ProbeAuthVerifier};

pub const PROBE_PATH: &str = "/probe/credential-test";
pub const PROBE_HEALTH_PATH: &str = "/healthz";
pub const PROBE_TOKEN_ENV: &str = "PROBE_INTERNAL_TOKEN";
pub const PROBE_TOKEN_PREVIOUS_ENV: &str = "PROBE_INTERNAL_TOKEN_PREVIOUS";
pub const MAX_PROBE_BODY_BYTES: usize = 256 * 1024;
pub const ADAPTER_DEADLINE_MS: u64 = 35_000;

pub const ADAPTER_FAILURE_REASON: &str = "The connector test could not be completed. This is a problem with the connector itself, not with the credentials — please retry, and report it if it persists.";
pub const TIMEOUT_REASON: &str = "The service did not answer in time. Check the address and the port, and whether a firewall is in between.";
pub const BUSY_REASON: &str = "Too many connection tests are running right now. Please wait a moment and try again.";

/// Never falls back to `SVC_INTERNAL_TOKEN`.
pub fn load_probe_auth_config() -> Result<ProbeAuthConfig, String> {
    load_auth_config("probe", PROBE_TOKEN_ENV, PROBE_TOKEN_PREVIOUS_ENV, |name| std::env::var(name).ok())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimiterSnapshot {
    pub active: usize,
    pub max_global: usize,
    pub max_per_org: usize,
    pub orgs: usize,
}

struct LimiterState {
    active: usize,
    active_by_org: HashMap<String, usize>,
}

pub struct ProbeLimiter {
    pub max_global: usize,
    pub max_per_org: usize,
    state: Arc<Mutex<LimiterState>>,
}

pub struct ProbePermit {
    state: Arc<Mutex<LimiterState>>,
    org_key: String,
    released: bool,
}

impl Drop for ProbePermit {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.active = st.active.saturating_sub(1);
        let next = st.active_by_org.get(&self.org_key).copied().unwrap_or(1).saturating_sub(1);
        if next == 0 {
            st.active_by_org.remove(&self.org_key);
        } else {
            st.active_by_org.insert(self.org_key.clone(), next);
        }
    }
}

impl ProbeLimiter {
    pub fn new(max_global: usize, max_per_org: usize) -> Self {
        let max_global = max_global.max(1);
        let capped = if max_global > 1 {
            max_per_org.min(max_global - 1)
        } else {
            1
        };
        Self {
            max_global,
            max_per_org: capped.max(1),
            state: Arc::new(Mutex::new(LimiterState {
                active: 0,
                active_by_org: HashMap::new(),
            })),
        }
    }

    pub fn try_acquire(&self, organization_id: Option<&str>) -> Option<ProbePermit> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.active >= self.max_global {
            return None;
        }
        let org_key = match organization_id {
            Some(s) if !s.trim().is_empty() => s.to_string(),
            _ => "__anonymous__".to_string(),
        };
        let current_org = st.active_by_org.get(&org_key).copied().unwrap_or(0);
        if current_org >= self.max_per_org {
            return None;
        }
        st.active += 1;
        st.active_by_org.insert(org_key.clone(), current_org + 1);
        Some(ProbePermit {
            state: Arc::clone(&self.state),
            org_key,
            released: false,
        })
    }

    pub fn snapshot(&self) -> LimiterSnapshot {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        LimiterSnapshot {
            active: st.active,
            max_global: self.max_global,
            max_per_org: self.max_per_org,
            orgs: st.active_by_org.len(),
        }
    }
}

pub struct ProbeServerOptions {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub auth: Option<ProbeAuthConfig>,
    pub max_global: Option<usize>,
    pub max_per_org: Option<usize>,
    pub adapter_deadline_ms: Option<u64>,
    pub clock_sec: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
    pub adapter_runtime: ProbeAdapterRuntime,
    /// Optional extra/override adapters (used in tests for `demo`, slow, throwing, or hanging adapters).
    pub custom_adapters: HashMap<String, CustomProbeAdapter>,
    pub log: Option<WorkerLogger>,
}

impl Default for ProbeServerOptions {
    fn default() -> Self {
        Self {
            host: None,
            port: None,
            auth: None,
            max_global: None,
            max_per_org: None,
            adapter_deadline_ms: None,
            clock_sec: None,
            adapter_runtime: ProbeAdapterRuntime::default(),
            custom_adapters: HashMap::new(),
            log: None,
        }
    }
}

pub struct RunningProbeServer {
    pub host: String,
    pub port: u16,
    pub addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
    in_flight: Arc<tokio::sync::Notify>,
    limiter: Arc<ProbeLimiter>,
}

impl RunningProbeServer {
    /// Stop accepting new requests and wait for all in-flight probe tests to finish.
    pub async fn stop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
        while self.limiter.snapshot().active > 0 {
            self.in_flight.notified().await;
        }
    }
}

struct ServerState {
    auth: ProbeAuthVerifier,
    limiter: Arc<ProbeLimiter>,
    in_flight_notify: Arc<tokio::sync::Notify>,
    adapter_deadline: Duration,
    clock_sec: Arc<dyn Fn() -> i64 + Send + Sync>,
    adapter_runtime: ProbeAdapterRuntime,
    custom_adapters: HashMap<String, CustomProbeAdapter>,
    log: WorkerLogger,
}

async fn read_body_bounded(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<String, BodyReadError> {
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| BodyReadError::ReadFailed)?;
        if let Ok(data) = frame.into_data() {
            if buf.len().saturating_add(data.len()) > max_bytes {
                return Err(BodyReadError::TooLarge);
            }
            buf.extend_from_slice(&data);
        }
    }
    String::from_utf8(buf).map_err(|_| BodyReadError::ReadFailed)
}

enum BodyReadError {
    TooLarge,
    ReadFailed,
}

fn safe_err_code(raw: Option<&str>) -> Option<&str> {
    let re = regex::Regex::new(r"^[A-Z][A-Z0-9_]{1,60}$").expect("valid regex");
    raw.filter(|s| re.is_match(s))
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<ServerState>,
) -> Response<Full<Bytes>> {
    let method = req.method().as_str().to_string();
    let pathname = req.uri().path().to_string();

    if req.method() == Method::GET && pathname == PROBE_HEALTH_PATH {
        let snap = state.limiter.snapshot();
        return json_response(
            StatusCode::OK,
            &json!({
                "status": "ok",
                "mode": "probe",
                "active": snap.active,
                "maxGlobal": snap.max_global,
                "maxPerOrg": snap.max_per_org,
                "orgs": snap.orgs,
            }),
        );
    }

    if req.method() != Method::POST || pathname != PROBE_PATH {
        // Drain small unread request bodies before responding so HTTP/1.1 clients on
        // macOS/Linux don't receive TCP RST instead of the 404 JSON response.
        let cl = req
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        if cl > 0 && cl <= 64 * 1024 {
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                read_body_bounded(req.into_body(), 64 * 1024),
            )
            .await;
        }
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({ "code": "NOT_FOUND", "message": "Not found" }),
        );
    }

    let start = Instant::now();
    let (parts, body) = req.into_parts();
    let raw_body = match read_body_bounded(body, MAX_PROBE_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            state.log.warn(
                "probe request body too large",
                json!({ "method": method, "path": pathname, "status": 413 }),
            );
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &json!({ "code": "PAYLOAD_TOO_LARGE", "message": "Request body too large" }),
            );
        }
        Err(BodyReadError::ReadFailed) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "code": "BAD_REQUEST", "message": "Failed to read request body" }),
            );
        }
    };

    let now_sec = (state.clock_sec)();
    match state
        .auth
        .verify(&parts.headers, &method, &pathname, &raw_body, now_sec)
    {
        ProbeAuthResult::Ok { used_previous } => {
            if used_previous {
                state.log.warn(
                    "probe request authenticated with previous token",
                    json!({ "method": method, "path": pathname }),
                );
            }
        }
        ProbeAuthResult::Err {
            status,
            code,
            message,
        } => {
            state.log.warn(
                "probe auth rejected",
                json!({ "method": method, "path": pathname, "status": status, "code": code }),
            );
            let sc = StatusCode::from_u16(status).unwrap_or(StatusCode::UNAUTHORIZED);
            return json_response(sc, &json!({ "code": code, "message": message }));
        }
    }

    let parsed: Value = match serde_json::from_str(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "code": "BAD_REQUEST", "message": "Invalid JSON body" }),
            );
        }
    };
    let Some(obj) = parsed.as_object() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "code": "BAD_REQUEST", "message": "Request body must be a JSON object" }),
        );
    };
    let Some(vendor) = obj.get("vendor").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "code": "BAD_REQUEST", "message": "vendor must be a non-empty string" }),
        );
    };
    let Some(fields) = obj.get("fields").and_then(Value::as_object) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "code": "BAD_REQUEST", "message": "fields must be a JSON object" }),
        );
    };
    let org_id = obj
        .get("organizationId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    let custom_adapter = state.custom_adapters.get(vendor).cloned();
    if custom_adapter.is_none() {
        if is_non_testable_vendor(vendor) {
            state.log.info(
                "probe non-testable vendor",
                json!({ "method": method, "path": pathname, "vendor": vendor, "organizationId": org_id, "status": 405 }),
            );
            return json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                &json!({
                    "code": "METHOD_NOT_ALLOWED",
                    "message": format!("No test adapter registered for vendor \"{vendor}\"."),
                }),
            );
        }
        if !is_known_probe_vendor(vendor) {
            state.log.info(
                "probe unknown vendor",
                json!({ "method": method, "path": pathname, "status": 404 }),
            );
            return json_response(
                StatusCode::NOT_FOUND,
                &json!({
                    "code": "NOT_FOUND",
                    "message": format!("No connector registered for vendor \"{vendor}\"."),
                }),
            );
        }
    }

    let Some(permit) = state.limiter.try_acquire(org_id) else {
        state.log.warn(
            "probe concurrency limit reached",
            json!({ "method": method, "path": pathname, "vendor": vendor, "organizationId": org_id, "status": 429 }),
        );
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            &json!({
                "ok": false,
                "durationMs": start.elapsed().as_millis() as u64,
                "reason": BUSY_REASON,
            }),
        );
    };

    let vendor_owned = vendor.to_string();
    let fields_owned: Map<String, Value> = fields.clone();
    let state_run = Arc::clone(&state);
    let work = async move {
        if let Some(ref custom) = custom_adapter {
            return AdapterDispatch::Completed(custom(fields_owned).await);
        }
        if let Some(ssrf_fail) =
            check_ssrf_gate(&vendor_owned, &fields_owned, &state_run.adapter_runtime).await
        {
            return AdapterDispatch::Completed(ssrf_fail);
        }
        dispatch_vendor(&vendor_owned, &fields_owned, &state_run.adapter_runtime).await
    };

    let outcome = tokio::time::timeout(
        state.adapter_deadline,
        std::panic::AssertUnwindSafe(Box::pin(work)).catch_unwind(),
    )
    .await;

    let duration_ms = start.elapsed().as_millis() as u64;
    drop(permit);
    state.in_flight_notify.notify_waiters();

    match outcome {
        Err(_elapsed) => {
            state.log.warn(
                "probe timed out",
                json!({ "method": method, "path": pathname, "vendor": vendor, "organizationId": org_id, "durationMs": duration_ms }),
            );
            json_response(
                StatusCode::OK,
                &json!({ "ok": false, "durationMs": duration_ms, "reason": TIMEOUT_REASON }),
            )
        }
        Ok(Err(_panic)) => {
            // Never log credential fields or arbitrary error messages that could echo secrets.
            state.log.error(
                "probe adapter threw",
                json!({
                    "method": method,
                    "path": pathname,
                    "vendor": vendor,
                    "organizationId": org_id,
                    "durationMs": duration_ms,
                    "errType": "Panic",
                    "errCode": safe_err_code(Some("ADAPTER_PANIC")),
                }),
            );
            json_response(
                StatusCode::OK,
                &json!({ "ok": false, "durationMs": duration_ms, "reason": ADAPTER_FAILURE_REASON }),
            )
        }
        Ok(Ok(AdapterDispatch::NotImplemented)) => {
            state.log.info(
                "probe vendor not yet ported",
                json!({ "method": method, "path": pathname, "vendor": vendor, "organizationId": org_id, "status": 501 }),
            );
            json_response(
                StatusCode::NOT_IMPLEMENTED,
                &json!({
                    "code": "PROBE_NOT_IMPLEMENTED",
                    "message": format!("Probe adapter for vendor \"{vendor}\" is not yet ported to Rust."),
                }),
            )
        }
        Ok(Ok(AdapterDispatch::Completed(ProbeAdapterResult::Ok))) => {
            state.log.info(
                "probe completed",
                json!({ "method": method, "path": pathname, "vendor": vendor, "organizationId": org_id, "ok": true, "durationMs": duration_ms }),
            );
            json_response(
                StatusCode::OK,
                &json!({ "ok": true, "durationMs": duration_ms }),
            )
        }
        Ok(Ok(AdapterDispatch::Completed(ProbeAdapterResult::Fail { reason }))) => {
            state.log.info(
                "probe completed",
                json!({ "method": method, "path": pathname, "vendor": vendor, "organizationId": org_id, "ok": false, "durationMs": duration_ms }),
            );
            json_response(
                StatusCode::OK,
                &json!({ "ok": false, "durationMs": duration_ms, "reason": reason }),
            )
        }
    }
}

pub async fn start_probe_server(mut opts: ProbeServerOptions) -> Result<RunningProbeServer, String> {
    opts.adapter_runtime.load_extra_ca()?;
    let auth_cfg = match opts.auth {
        Some(a) => a,
        None => load_probe_auth_config()?,
    };
    let host = opts
        .host
        .or_else(|| std::env::var("PROBE_HOST").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = opts
        .port
        .or_else(|| {
            std::env::var("PROBE_PORT")
                .ok()
                .and_then(|s| s.trim().parse::<u16>().ok())
        })
        .unwrap_or(8090);
    let max_global = opts
        .max_global
        .unwrap_or_else(|| positive_env("PROBE_MAX_CONCURRENCY", 16));
    let max_per_org = opts
        .max_per_org
        .unwrap_or_else(|| positive_env("PROBE_MAX_PER_ORG", 4));
    let adapter_deadline_ms = opts.adapter_deadline_ms.unwrap_or(ADAPTER_DEADLINE_MS);
    let clock_sec = opts
        .clock_sec
        .unwrap_or_else(|| Arc::new(|| chrono::Utc::now().timestamp()));
    let log = opts.log.unwrap_or_else(WorkerLogger::stdout);

    let limiter = Arc::new(ProbeLimiter::new(max_global, max_per_org));
    let in_flight_notify = Arc::new(tokio::sync::Notify::new());
    let listener = TcpListener::bind(format!("{host}:{port}"))
        .await
        .map_err(|e| format!("failed to bind probe server on {host}:{port}: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read probe local_addr: {e}"))?;
    let bound_port = addr.port();

    log.info(
        "probe server listening",
        json!({
            "host": host,
            "port": bound_port,
            "maxGlobal": limiter.max_global,
            "maxPerOrg": limiter.max_per_org,
            "vendors": crate::probe_adapters::KNOWN_PROBE_VENDORS.len(),
        }),
    );

    let state = Arc::new(ServerState {
        auth: ProbeAuthVerifier::new(auth_cfg, "probe"),
        limiter: Arc::clone(&limiter),
        in_flight_notify: Arc::clone(&in_flight_notify),
        adapter_deadline: Duration::from_millis(adapter_deadline_ms),
        clock_sec,
        adapter_runtime: opts.adapter_runtime,
        custom_adapters: opts.custom_adapters,
        log: log.clone(),
    });

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((stream, caller)) = accept_res else {
                        continue;
                    };
                    let conn_state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let st = Arc::clone(&conn_state);
                            async move {
                                // A check whether we live says nothing in a trace, and comes every few seconds.
                                if req.uri().path() == PROBE_HEALTH_PATH {
                                    return Ok::<_, Infallible>(handle_request(req, st).await);
                                }
                                let span = telemetry::served_span(req.method().as_str(), req.headers(), addr, caller);
                                let answer = span.around(handle_request(req, st)).await;
                                span.answered(answer.status().as_u16());
                                Ok(answer)
                            }
                        });
                        let conn = http1::Builder::new()
                            .timer(hyper_util::rt::TokioTimer::new())
                            .keep_alive(true)
                            .header_read_timeout(Duration::from_secs(10))
                            .serve_connection(io, svc);
                        let _ = conn.await;
                    });
                }
            }
        }
    });

    Ok(RunningProbeServer {
        host,
        port: bound_port,
        addr,
        shutdown_tx,
        accept_task: Some(accept_task),
        in_flight: in_flight_notify,
        limiter,
    })
}
