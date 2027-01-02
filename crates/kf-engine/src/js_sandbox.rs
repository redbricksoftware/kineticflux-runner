//! Sandboxed JavaScript execution using QuickJS-ng (`qjs-wasi.wasm`) inside `wasmtime`.
//!
//! Pinned artifact:
//! - Source: `quickjs-ng/quickjs` release `v0.19.0` (`qjs-wasi.wasm`, 1,585,697 bytes)
//! - SHA-256: `bfc10fe54bea5428cc25c90284eefa06e91f48ec57c4c5c2407f838da61d4f22`
//!
//! Security guarantees (matching `runner/src/components/data-mapper/transforms/jsTransformHost.ts`):
//! - Zero filesystem preopens, zero env inheritance, zero network access, zero host args leak.
//! - Per-store deadline and cancel isolation via `wasmtime::Store::epoch_deadline_callback`
//!   (cancelling one run stops only that store, never other runs on the worker).
//! - Stops infinite loops, slow regular expressions, and uninterruptible native C builtins such as
//!   `String.normalize('NFC')`.
//! - Memory limit enforced both by QuickJS (`--memory-limit` with wrapper headroom) and
//!   `wasmtime::StoreLimits`.
//! - Bounded concurrency pool (`max_workers = min(JS_TRANSFORM_MAX_WORKERS ?? WORKER_CONCURRENCY ?? 4, 8)`,
//!   `max_queue_depth = max_workers * 4`) matching `resolveJsTransformPoolLimits()`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{watch, Semaphore};
use wasmtime::{
    Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, Trap, UpdateDeadline,
};
use wasmtime_wasi::p1::{self, WasiP1Ctx};
use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::WasiCtxBuilder;

use crate::memory_budget::{MemoryBudget, MemoryBudgetError, MemoryLease, DEFAULT_BUDGET_WAIT_TIMEOUT};
use crate::raw_json::DEFAULT_MAX_DEPTH;

const QJS_WASI_BYTES: &[u8] = include_bytes!("../assets/qjs-wasi.wasm");

const QJS_READY_MODULE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/qjs-wasi.cwasm"));

const EPOCH_TICK_MS: u64 = 5;
const STDOUT_CAP_BYTES: usize = 32 * 1024 * 1024;
/// Ten megabytes of characters that take six each in JSON.
const LIBRARY_STDOUT_CAP_BYTES: usize = 64 * 1024 * 1024;
/// Templates at a time. They have places of their own: one can take seconds, and transforms must not wait for it.
const MAX_LIBRARIES: usize = 4;
const STDERR_CAP_BYTES: usize = 64 * 1024;
const JS_TRANSFORM_SOURCE_MAX: usize = 10_000;
const DEFAULT_TIMEOUT_MS: u64 = 100;
const DEFAULT_MEMORY_MB: usize = 8;
/// QuickJS heap headroom reserved for the WASI wrapper (stdin JSON text, dual parse, and
/// stdout JSON serialization) because `qjs-wasi.wasm` cannot stream via C host callbacks.
const WRAPPER_MEMORY_HEADROOM_MB: usize = 56;
/// Extra linear-memory slack above QuickJS's `--memory-limit` so QuickJS reports clean OOM
/// before `wasmtime::StoreLimits` hard-traps `memory.grow`.
const WASM_STORE_MEMORY_SLACK_MB: usize = 24;
/// QuickJS JS stack guard sized so QuickJS-ng v0.19.0 reaches Node's recursion depth (~1,702)
/// while still staying well inside `qjs-wasi.wasm`'s ~2.13 MiB linear-memory C stack segment.
const STACK_SIZE_KB: usize = 1024;
/// Host/WASM call stack cap for `wasmtime`. Execution runs on dedicated 8 MiB OS worker threads.
const MAX_WASM_STACK_BYTES: usize = 4 * 1024 * 1024;
const ASYNC_STACK_SIZE_BYTES: usize = 8 * 1024 * 1024;
const WORKER_OS_STACK_BYTES: usize = 8 * 1024 * 1024;
/// Total QuickJS heap reserved per pool slot (user limit + wrapper headroom).
pub const JS_SANDBOX_DEFAULT_SLOT_BYTES: usize =
    (DEFAULT_MEMORY_MB + WRAPPER_MEMORY_HEADROOM_MB) * 1024 * 1024;
/// Matches `DEFAULT_MAX_DEPTH` (512): deeper JS outputs are refused before becoming a `Value`.
const MAX_JSON_DEPTH: usize = DEFAULT_MAX_DEPTH;
const POOL_HARD_CAP: usize = 8;
const DEFAULT_JOB_CONCURRENCY: usize = 4;
const QUEUE_DEPTH_PER_WORKER: usize = 4;

const OK_UNDEFINED_ENVELOPE: &str = r#"{"ok":true,"isUndefined":true}"#;
const OK_VALUE_PREFIX: &str = r#"{"ok":true,"isUndefined":false,"value":"#;

#[derive(Debug, Clone, thiserror::Error)]
pub enum JsSandboxError {
    #[error("js transform: script execution timed out (exceeded {0}ms budget)")]
    Timeout(u64),
    #[error("js transform: aborted")]
    Aborted,
    #[error("js transform: worker pool is saturated ({max_workers} workers, {max_queue_depth} queued) — transform rejected rather than queued")]
    PoolBusy {
        max_workers: usize,
        max_queue_depth: usize,
    },
    #[error("js transform: timed out after {0}ms waiting for a pool worker")]
    PoolTimeout(u64),
    #[error("js transform: worker failed: {0}")]
    Worker(String),
    #[error("SyntaxError: {0}")]
    Syntax(String),
    #[error("{0}")]
    User(String),
    /// Only for templates; a transform gets `User`.
    #[error("out of memory")]
    OutOfMemory,
    #[error("js transform: failed to marshal input value into the sandbox")]
    Marshal,
    #[error("{0}")]
    InvalidInput(String),
}

impl JsSandboxError {
    /// True when the failure reflects sandbox unavailability/saturation rather than user data.
    pub fn is_unavailable(&self) -> bool {
        matches!(
            self,
            Self::PoolBusy { .. } | Self::PoolTimeout(_) | Self::Worker(_)
        )
    }
}

struct StoreData {
    wasi: WasiP1Ctx,
    limits: StoreLimits,
    aborted: Arc<AtomicBool>,
    deadline: Instant,
    timed_out: bool,
}

struct JsSandboxPool {
    engine: Engine,
    module: Module,
    was_compiled_before: bool,
    sem: Arc<Semaphore>,
    libraries: Arc<Semaphore>,
    waiting: AtomicUsize,
    max_workers: usize,
    max_queue_depth: usize,
}

/// `qjs-wasi.wasm` as `build.rs` compiled it. Compiling it at the start takes half a second.
#[allow(unsafe_code)]
fn ready_module(engine: &Engine) -> Result<Module, wasmtime::Error> {
    // SAFETY: these bytes come from `Engine::precompile_module` in our own `build.rs` and are part of the program.
    // wasmtime itself refuses them if its version, its settings or the processor don't fit.
    unsafe { Module::deserialize(engine, QJS_READY_MODULE) }
}

static POOL: OnceLock<Result<JsSandboxPool, String>> = OnceLock::new();

fn read_positive_env(name: &str) -> Option<usize> {
    std::env::var(name)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
}

fn pool() -> Result<&'static JsSandboxPool, JsSandboxError> {
    let res = POOL.get_or_init(|| {
        let mut cfg = crate::js_engine_config::compile_config();
        cfg.async_stack_size(ASYNC_STACK_SIZE_BYTES);
        cfg.max_wasm_stack(MAX_WASM_STACK_BYTES);
        let engine = Engine::new(&cfg).map_err(|e| format!("wasmtime engine init: {e}"))?;
        let (module, was_compiled_before) = match ready_module(&engine) {
            Ok(module) => (module, true),
            // A processor without something that the build counted on.
            Err(_) => (Module::new(&engine, QJS_WASI_BYTES).map_err(|e| format!("compile qjs-wasi.wasm: {e}"))?, false),
        };

        // Single background epoch ticker enforcing per-store deadlines across all calls.
        let engine_ticker = engine.clone();
        std::thread::Builder::new()
            .name("kf-qjs-epoch".to_string())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_millis(EPOCH_TICK_MS));
                engine_ticker.increment_epoch();
            })
            .map_err(|e| format!("spawn epoch ticker: {e}"))?;

        let configured = read_positive_env("JS_TRANSFORM_MAX_WORKERS")
            .or_else(|| read_positive_env("WORKER_CONCURRENCY"))
            .unwrap_or(DEFAULT_JOB_CONCURRENCY);
        let max_workers = configured.min(POOL_HARD_CAP);
        let max_queue_depth = max_workers * QUEUE_DEPTH_PER_WORKER;

        Ok(JsSandboxPool {
            engine,
            module,
            was_compiled_before,
            sem: Arc::new(Semaphore::new(max_workers)),
            libraries: Arc::new(Semaphore::new(max_workers.min(MAX_LIBRARIES))),
            waiting: AtomicUsize::new(0),
            max_workers,
            max_queue_depth,
        })
    });
    res.as_ref().map_err(|e| JsSandboxError::Worker(e.clone()))
}

async fn get_pool_async() -> Result<&'static JsSandboxPool, JsSandboxError> {
    if let Some(res) = POOL.get() {
        return res.as_ref().map_err(|e| JsSandboxError::Worker(e.clone()));
    }
    tokio::task::spawn_blocking(pool)
        .await
        .map_err(|e| JsSandboxError::Worker(format!("sandbox init task failed: {e}")))?
}

/// Pre-compile `qjs-wasi.wasm` off the async runtime thread.
/// Call during worker startup before `register_worker`.
pub async fn warm_js_sandbox() -> Result<Duration, JsSandboxError> {
    let t0 = Instant::now();
    let _ = get_pool_async().await?;
    Ok(t0.elapsed())
}

/// False if this processor could not use what the build made, so that every start compiles the sandbox again.
pub fn sandbox_was_compiled_before() -> bool {
    pool().is_ok_and(|p| p.was_compiled_before)
}

/// Wait until the watch channel value becomes `true`.
/// Never treats `changed()` carrying `false` or sender drop as a cancellation.
async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *rx.borrow() {
            return;
        }
    }
}

#[derive(Debug, Deserialize)]
struct QjsErrorEnvelope {
    ok: bool,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[cfg_attr(test, derive(Debug))]
enum ParsedEnvelope {
    Undefined,
    Value(Value),
    Err {
        kind: Option<String>,
        message: String,
    },
}

fn parse_value_with_depth_limit(raw: &str, max_depth: usize) -> Result<Value, JsSandboxError> {
    crate::raw_json::parse_json_value_bounded(raw, max_depth).map_err(|error| {
        JsSandboxError::User(match error {
            crate::raw_json::RawJsonError::MaxDepthExceeded(most) => format!("JSON nesting exceeds maximum depth ({most})"),
            _ => "js transform: result is not valid JSON".to_string(),
        })
    })
}

fn parse_qjs_envelope(stdout: &str) -> Result<ParsedEnvelope, JsSandboxError> {
    let trimmed = stdout.trim();
    if trimmed == OK_UNDEFINED_ENVELOPE {
        return Ok(ParsedEnvelope::Undefined);
    }
    if let Some(rest) = trimmed.strip_prefix(OK_VALUE_PREFIX) {
        if let Some(raw_val) = rest.strip_suffix('}') {
            let val = parse_value_with_depth_limit(raw_val, MAX_JSON_DEPTH)?;
            return Ok(ParsedEnvelope::Value(val));
        }
    }
    let env: QjsErrorEnvelope = serde_json::from_str(trimmed)
        .map_err(|_| JsSandboxError::Worker("sandbox returned an invalid response".to_string()))?;
    if env.ok {
        return Err(JsSandboxError::Worker(
            "sandbox returned an invalid response".to_string(),
        ));
    }
    Ok(ParsedEnvelope::Err {
        kind: env.kind,
        message: env.message.unwrap_or_else(|| "unknown error".to_string()),
    })
}

/// Strip WASM backtraces and internal stack lines from stderr before surfacing any message.
fn classify_qjs_stderr(stderr_bytes: &[u8]) -> Option<JsSandboxError> {
    let raw = String::from_utf8_lossy(stderr_bytes);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("out of memory") {
        return Some(JsSandboxError::User("out of memory".to_string()));
    }
    if lower.contains("stack overflow") || lower.contains("maximum call stack size exceeded") {
        return Some(JsSandboxError::User("stack overflow".to_string()));
    }
    let first_line = trimmed
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("at ") && !l.starts_with("wasm backtrace"))
        .unwrap_or("");
    if let Some(rest) = first_line.strip_prefix("SyntaxError:") {
        return Some(JsSandboxError::Syntax(rest.trim().to_string()));
    }
    if first_line == "null" {
        return Some(JsSandboxError::User("out of memory".to_string()));
    }
    if first_line.starts_with("InternalError:")
        || first_line.starts_with("TypeError:")
        || first_line.starts_with("ReferenceError:")
        || first_line.starts_with("RangeError:")
        || first_line.starts_with("URIError:")
    {
        let msg = first_line
            .split_once(':')
            .map(|(_, m)| m.trim())
            .unwrap_or(first_line);
        return Some(JsSandboxError::User(msg.to_string()));
    }
    None
}

/// RAII guard decrementing the bounded queue waiter count even if the caller's future is dropped.
struct WaitingGuard<'a>(&'a AtomicUsize);

impl Drop for WaitingGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// RAII guard stopping an in-flight cancel listener and WASM store if the caller's future is dropped.
struct ExecAbortGuard {
    cancel_task: Option<tokio::task::JoinHandle<()>>,
    aborted: Arc<AtomicBool>,
    engine: Engine,
    finished: bool,
}

impl ExecAbortGuard {
    fn mark_finished(&mut self) {
        self.finished = true;
    }
}

impl Drop for ExecAbortGuard {
    fn drop(&mut self) {
        if let Some(ct) = self.cancel_task.take() {
            ct.abort();
        }
        if !self.finished {
            self.aborted.store(true, Ordering::SeqCst);
            self.engine.increment_epoch();
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Work {
    Transform,
    /// A library of ours with what a customer wrote as its input: templates and schemas.
    Library,
}

/// Waits for a place without a limit: each one that waits belongs to a run, and leaves when that is cancelled.
async fn place_for_library(pool: &JsSandboxPool, cancel_rx: Option<watch::Receiver<bool>>) -> Result<tokio::sync::OwnedSemaphorePermit, JsSandboxError> {
    let place = Arc::clone(&pool.libraries).acquire_owned();
    let place = match cancel_rx {
        Some(mut cancelled) => tokio::select! {
            place = place => place,
            _ = wait_for_cancel(&mut cancelled) => return Err(JsSandboxError::Aborted),
        },
        None => place.await,
    };
    place.map_err(|_| JsSandboxError::Worker("pool closed".to_string()))
}

/// Core WASI execution helper: passes `stdin_payload` to `qjs-wasi.wasm` running `bootstrap_js`,
/// enforces per-store epoch timeout + `cancel_rx` abort + memory caps + `MemoryBudget` admission,
/// and parses the envelope on the dedicated 8 MiB OS worker thread.
async fn exec_qjs_envelope(
    work: Work,
    bootstrap_js: &'static str,
    stdin_payload: Vec<u8>,
    timeout_ms: u64,
    memory_mb: usize,
    cancel_rx: Option<watch::Receiver<bool>>,
    budget_ctx: Option<(Arc<MemoryBudget>, u64)>,
) -> Result<ParsedEnvelope, JsSandboxError> {
    if cancel_rx.as_ref().is_some_and(|r| *r.borrow()) {
        return Err(JsSandboxError::Aborted);
    }
    let p = get_pool_async().await?;

    // Bounded waiter queue matching jsTransformHost.ts load shedding.
    let permit = match Arc::clone(&p.sem).try_acquire_owned() {
        _ if work == Work::Library => place_for_library(p, cancel_rx.clone()).await?,
        Ok(permit) => permit,
        Err(_) => {
            let prev = p.waiting.fetch_add(1, Ordering::SeqCst);
            let _waiting_guard = WaitingGuard(&p.waiting);
            if prev >= p.max_queue_depth {
                return Err(JsSandboxError::PoolBusy {
                    max_workers: p.max_workers,
                    max_queue_depth: p.max_queue_depth,
                });
            }
            let queue_wait_ms =
                (p.max_queue_depth as u64).saturating_mul(timeout_ms.saturating_add(500));
            let res = if let Some(mut crx) = cancel_rx.clone() {
                tokio::select! {
                    acq = tokio::time::timeout(
                        Duration::from_millis(queue_wait_ms),
                        Arc::clone(&p.sem).acquire_owned(),
                    ) => match acq {
                        Ok(Ok(permit)) => Ok(permit),
                        Ok(Err(_)) => Err(JsSandboxError::Worker("pool closed".to_string())),
                        Err(_) => Err(JsSandboxError::PoolTimeout(queue_wait_ms)),
                    },
                    _ = wait_for_cancel(&mut crx) => Err(JsSandboxError::Aborted),
                }
            } else {
                match tokio::time::timeout(
                    Duration::from_millis(queue_wait_ms),
                    Arc::clone(&p.sem).acquire_owned(),
                )
                .await
                {
                    Ok(Ok(permit)) => Ok(permit),
                    Ok(Err(_)) => Err(JsSandboxError::Worker("pool closed".to_string())),
                    Err(_) => Err(JsSandboxError::PoolTimeout(queue_wait_ms)),
                }
            };
            res?
        }
    };

    // R1h.3: account the full QuickJS slot footprint (user limit + wrapper headroom) in MemoryBudget.
    let qjs_mem_mb = memory_mb.saturating_add(WRAPPER_MEMORY_HEADROOM_MB);
    let slot_bytes = qjs_mem_mb.saturating_mul(1024 * 1024);
    let mem_lease: Option<MemoryLease> = match budget_ctx {
        Some((ref budget, run_id)) => {
            let lease = budget
                .acquire_admission(
                    run_id,
                    slot_bytes,
                    cancel_rx.as_ref(),
                    DEFAULT_BUDGET_WAIT_TIMEOUT,
                )
                .await
                .map_err(|e| match e {
                    MemoryBudgetError::Cancelled => JsSandboxError::Aborted,
                    MemoryBudgetError::WaitTimeout { .. } => {
                        JsSandboxError::PoolTimeout(DEFAULT_BUDGET_WAIT_TIMEOUT.as_millis() as u64)
                    }
                    MemoryBudgetError::Exceeded { .. } => JsSandboxError::Worker(e.to_string()),
                })?;
            Some(lease)
        }
        None => None,
    };

    let aborted_flag = Arc::new(AtomicBool::new(false));
    let cancel_task = cancel_rx.map(|mut crx| {
        let af = Arc::clone(&aborted_flag);
        let engine = p.engine.clone();
        tokio::spawn(async move {
            wait_for_cancel(&mut crx).await;
            af.store(true, Ordering::SeqCst);
            // Bump epoch once so epoch_deadline_callback checks each store's own flag/deadline.
            engine.increment_epoch();
        })
    });
    let mut exec_guard = ExecAbortGuard {
        cancel_task,
        aborted: Arc::clone(&aborted_flag),
        engine: p.engine.clone(),
        finished: false,
    };

    let engine = p.engine.clone();
    let module = p.module.clone();
    let af_run = Arc::clone(&aborted_flag);
    // Allow brief slack for WASI/QuickJS boot while keeping tight enforcement.
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.saturating_add(30));
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let spawn_res = std::thread::Builder::new()
        .name("kf-qjs-exec".to_string())
        .stack_size(WORKER_OS_STACK_BYTES)
        .spawn(move || {
            let _permit = permit;
            let _mem_lease = mem_lease;
            let res = (|| -> Result<ParsedEnvelope, JsSandboxError> {
        if af_run.load(Ordering::Acquire) {
            return Err(JsSandboxError::Aborted);
        }

        let stdin_pipe = MemoryInputPipe::new(stdin_payload);
        let stdout_pipe = MemoryOutputPipe::new(if work == Work::Library { LIBRARY_STDOUT_CAP_BYTES } else { STDOUT_CAP_BYTES });
        let stderr_pipe = MemoryOutputPipe::new(STDERR_CAP_BYTES);

        let qjs_mem_mb = memory_mb.saturating_add(WRAPPER_MEMORY_HEADROOM_MB);
        let mem_limit_arg = format!("{qjs_mem_mb}M");
        let stack_arg = format!("{STACK_SIZE_KB}K");
        let wasi = WasiCtxBuilder::new()
            .stdin(stdin_pipe)
            .stdout(stdout_pipe.clone())
            .stderr(stderr_pipe.clone())
            .args(&[
                "qjs",
                "--std",
                "--memory-limit",
                mem_limit_arg.as_str(),
                "--stack-size",
                stack_arg.as_str(),
                "-e",
                bootstrap_js,
            ])
            .build_p1();

        let limits = StoreLimitsBuilder::new()
            .memory_size((qjs_mem_mb.saturating_add(WASM_STORE_MEMORY_SLACK_MB)) * 1024 * 1024)
            .instances(1)
            .tables(2)
            .memories(1)
            .build();

        let mut store = Store::new(
            &engine,
            StoreData {
                wasi,
                limits,
                aborted: Arc::clone(&af_run),
                deadline,
                timed_out: false,
            },
        );
        store.limiter(|d| &mut d.limits);
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|mut ctx| {
            let d = ctx.data_mut();
            if d.aborted.load(Ordering::Acquire) {
                return Err(wasmtime::Error::msg("aborted"));
            }
            if Instant::now() >= d.deadline {
                d.timed_out = true;
                return Err(wasmtime::Error::msg("timeout"));
            }
            Ok(UpdateDeadline::Continue(1))
        });

        let mut linker: Linker<StoreData> = Linker::new(&engine);
        p1::add_to_linker_sync(&mut linker, |d: &mut StoreData| &mut d.wasi)
            .map_err(|e| JsSandboxError::Worker(format!("wasi linker: {e}")))?;

        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|e| JsSandboxError::Worker(format!("instantiate qjs: {e}")))?;
        let start = instance
            .get_typed_func::<(), ()>(&mut store, "_start")
            .map_err(|e| JsSandboxError::Worker(format!("missing _start: {e}")))?;

        let call_res = start.call(&mut store, ());
        let stdout_bytes = stdout_pipe.contents();
        let stderr_bytes = stderr_pipe.contents();
        let was_aborted = store.data().aborted.load(Ordering::Acquire);
        let was_timed_out = store.data().timed_out;

        if let Err(err) = call_res {
            if let Some(exit) = err.downcast_ref::<wasmtime_wasi::I32Exit>() {
                if exit.0 == 0 {
                    let stdout = String::from_utf8(stdout_bytes.to_vec())
                        .map_err(|_| JsSandboxError::Worker("invalid utf-8 stdout".to_string()))?;
                    return parse_qjs_envelope(&stdout);
                }
                if was_aborted {
                    return Err(JsSandboxError::Aborted);
                }
                if was_timed_out {
                    return Err(JsSandboxError::Timeout(timeout_ms));
                }
                if let Some(user_err) = classify_qjs_stderr(&stderr_bytes) {
                    return Err(user_err);
                }
                // QuickJS exits 1 with empty stdout/stderr when OOM prevents even formatting the exception.
                if exit.0 == 1 && stdout_bytes.is_empty() && stderr_bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    return Err(JsSandboxError::User("out of memory".to_string()));
                }
                return Err(JsSandboxError::Worker(format!("qjs exited {}", exit.0)));
            }
            if was_aborted {
                return Err(JsSandboxError::Aborted);
            }
            if was_timed_out {
                return Err(JsSandboxError::Timeout(timeout_ms));
            }
            if let Some(trap) = err.downcast_ref::<Trap>() {
                match *trap {
                    Trap::StackOverflow => {
                        return Err(JsSandboxError::User("stack overflow".to_string()));
                    }
                    Trap::Interrupt => {
                        return Err(JsSandboxError::Timeout(timeout_ms));
                    }
                    _ => {}
                }
            }
            if let Some(user_err) = classify_qjs_stderr(&stderr_bytes) {
                return Err(user_err);
            }
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            if lower.contains("aborted") {
                return Err(JsSandboxError::Aborted);
            }
            if lower.contains("timeout") || lower.contains("interrupt") {
                return Err(JsSandboxError::Timeout(timeout_ms));
            }
            if lower.contains("stack overflow") {
                return Err(JsSandboxError::User("stack overflow".to_string()));
            }
            if lower.contains("memory") || lower.contains("allocation") {
                return Err(JsSandboxError::User("out of memory".to_string()));
            }
            return Err(JsSandboxError::Worker("sandbox execution failed".to_string()));
        }

        let stdout = String::from_utf8(stdout_bytes.to_vec())
            .map_err(|_| JsSandboxError::Worker("invalid utf-8 stdout".to_string()))?;
        parse_qjs_envelope(&stdout)
            })();
            let _ = done_tx.send(res);
        });

    if spawn_res.is_err() {
        exec_guard.mark_finished();
        return Err(JsSandboxError::Worker("failed to spawn sandbox thread".to_string()));
    }

    let join_res = done_rx.await;
    exec_guard.mark_finished();
    drop(exec_guard);

    match join_res {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(JsSandboxError::Worker("sandbox task failed".to_string())),
    }
}

/// Bootstrap script for user `{ kind: "js", source }` transforms and JS dynamic fields.
/// Wrapped in an IIFE so no helper bindings exist in global lexical scope.
/// Saves every builtin before deleting host globals or evaluating user code.
/// Uses newline-delimited stdin framing and raw envelope concatenation on stdout
/// so `JSON.stringify` / `Object.prototype.toJSON` overrides cannot break the envelope.
const JS_TRANSFORM_BOOTSTRAP: &str = r#"
(function() {
  const __std = globalThis.std;
  const __in = __std.in;
  const __out = __std.out;
  const __puts = __out.puts.bind(__out);
  const __flush = __out.flush.bind(__out);
  const __getline = __in.getline.bind(__in);
  const __jsonParse = JSON.parse;
  const __jsonStringify = JSON.stringify;
  const __isFinite = Number.isFinite;
  const __String = String;
  const __Promise = Promise;
  const __objToString = Object.prototype.toString;
  const __reflectApply = Reflect.apply;
  const __eval = eval;
  const __global = globalThis;

  const __emitErr = (kind, message) => {
    __puts('{"ok":false,"kind":' + __jsonStringify(kind) + ',"message":' + __jsonStringify(message) + '}');
    __flush();
  };

  let __header;
  let __val;
  let __src;
  try {
    const __hdrLine = __getline();
    __header = __jsonParse(__hdrLine);
    if (__header.sameValueAndSource) {
      let __line = __getline();
      __val = __jsonParse(__line);
      __src = __jsonParse(__line);
      __line = null;
    } else {
      if (__header.hasValue) {
        let __vLine = __getline();
        __val = __jsonParse(__vLine);
        __vLine = null;
      }
      if (__header.hasRecordSource) {
        let __sLine = __getline();
        __src = __jsonParse(__sLine);
        __sLine = null;
      }
    }
  } catch (err) {
    const msg = err && typeof err === 'object' && 'message' in err ? __String(err.message) : __String(err);
    const lower = msg.toLowerCase();
    if (lower.includes('out of memory')) {
      __emitErr('user', 'out of memory');
    } else {
      __emitErr('marshal', 'js transform: failed to marshal input value into the sandbox');
    }
    return;
  }

  delete __global.std;
  delete __global.os;
  delete __global.scriptArgs;
  delete __global.print;
  delete __global.console;
  delete __global.__loadScript;
  delete __global.gc;
  delete __global.bjson;
  delete __global.navigator;
  delete __global.performance;
  delete __global.queueMicrotask;
  delete __global.btoa;
  delete __global.atob;
  delete __global.DOMException;
  delete __global.argv0;
  delete __global.execArgv;

  try {
    __global.__kf_value = __val;
    __global.__kf_source = __src;
    __val = undefined;
    __src = undefined;
    const __wrapped = '(function() {\nconst value = globalThis.__kf_value;\nconst $source = globalThis.__kf_source;\ndelete globalThis.__kf_value;\ndelete globalThis.__kf_source;\n' + __header.source + '\n})()';
    __header = null;
    const __res = (0, __eval)(__wrapped);
    if (__res === undefined) {
      __puts('{"ok":true,"isUndefined":true}');
      __flush();
    } else if (typeof __res === 'number' && !__isFinite(__res)) {
      __puts('{"ok":true,"isUndefined":false,"value":null}');
      __flush();
    } else if (
      __res !== null &&
      typeof __res === 'object' &&
      (__res instanceof __Promise || __reflectApply(__objToString, __res, []) === '[object Promise]')
    ) {
      __emitErr('user', 'js transform: async functions and Promises are not supported');
    } else {
      const __json = __jsonStringify(__res);
      if (__json === undefined) {
        __puts('{"ok":true,"isUndefined":true}');
      } else {
        __puts('{"ok":true,"isUndefined":false,"value":');
        __puts(__json);
        __puts('}');
      }
      __flush();
    }
  } catch (err) {
    try {
      const name = err && typeof err === 'object' ? err.name : undefined;
      const msg = err && typeof err === 'object' && 'message' in err ? __String(err.message) : __String(err);
      if (name === 'SyntaxError') {
        __emitErr('syntax', 'SyntaxError: ' + msg);
      } else if (name === 'InternalError' && msg === 'interrupted') {
        __emitErr('timeout', 'Script execution timed out');
      } else if (name === 'RangeError' && msg === 'Maximum call stack size exceeded') {
        __emitErr('user', 'stack overflow');
      } else {
        __emitErr('user', msg);
      }
    } catch (_) {
      __puts('{"ok":false,"kind":"user","message":"out of memory"}');
      __flush();
    }
  }
})();
"#;

/// Bootstrap script for B8 `REGEX_REPLACE` running inside the same stoppable QuickJS sandbox,
/// implementing Node's exact `MEASURED_REPLACE` algorithm from `transforms/builtins.ts`.
const REGEX_REPLACE_BOOTSTRAP: &str = r#"
(function() {
  const __std = globalThis.std;
  const __in = __std.in;
  const __out = __std.out;
  const __puts = __out.puts.bind(__out);
  const __flush = __out.flush.bind(__out);
  const __readAll = __in.readAsString.bind(__in);
  const __jsonParse = JSON.parse;
  const __jsonStringify = JSON.stringify;
  const __String = String;
  const __global = globalThis;
  const __req = __jsonParse(__readAll());
  delete __global.std;
  delete __global.os;
  delete __global.scriptArgs;
  delete __global.print;
  delete __global.console;
  delete __global.__loadScript;
  delete __global.gc;
  delete __global.bjson;
  delete __global.navigator;
  delete __global.performance;
  delete __global.queueMicrotask;
  delete __global.btoa;
  delete __global.atob;
  delete __global.DOMException;
  delete __global.argv0;
  delete __global.execArgv;
  try {
    const { input, pattern, flags, replacement, maxOutput, measure } = __req;
    let out;
    if (!measure) {
      out = input.replace(new RegExp(pattern, flags), replacement);
    } else {
      const re = new RegExp(pattern, flags);
      const stop = {};
      let total = input.length;
      let plan;
      const read = (captures, hasNames) => {
        const p = { literal: 0, whole: 0, before: 0, after: 0, numbered: new Map(), named: new Map() };
        const add = (map, key) => map.set(key, (map.get(key) ?? 0) + 1);
        for (let i = 0; i < replacement.length; ) {
          const next = replacement[i] === '$' ? replacement[i + 1] : undefined;
          const close = next === '<' && hasNames ? replacement.indexOf('>', i + 2) : -1;
          const two = /^[0-9]{2}/.test(replacement.slice(i + 1, i + 3)) ? Number(replacement.slice(i + 1, i + 3)) : 0;
          if (next === '$') { p.literal += 1; i += 2; }
          else if (next === '&') { p.whole += 1; i += 2; }
          else if (next === '`') { p.before += 1; i += 2; }
          else if (next === "'") { p.after += 1; i += 2; }
          else if (close !== -1) { add(p.named, replacement.slice(i + 2, close)); i = close + 1; }
          else if (next !== undefined && two >= 1 && two <= captures) { add(p.numbered, two); i += 3; }
          else if (next >= '1' && next <= '9' && Number(next) <= captures) { add(p.numbered, Number(next)); i += 2; }
          else { p.literal += 1; i += 1; }
        }
        return p;
      };
      const count = (...args) => {
        const names = typeof args[args.length - 1] === 'object' ? args.pop() : undefined;
        const position = args[args.length - 2];
        const matched = args[0].length;
        plan ??= read(args.length - 3, names !== undefined);
        total += plan.literal + (plan.whole - 1) * matched + plan.before * position + plan.after * Math.max(0, input.length - position - matched);
        for (const [n, times] of plan.numbered) total += times * (args[n]?.length ?? 0);
        for (const [name, times] of plan.named) total += times * (names[name]?.length ?? 0);
        if (total - (input.length - position) > maxOutput) throw stop;
        return '';
      };
      try {
        input.replace(re, count);
      } catch (e) {
        if (e === stop) {
          __puts('{"ok":true,"isUndefined":false,"value":null}');
          __flush();
          return;
        }
        throw e;
      }
      if (total > maxOutput) {
        __puts('{"ok":true,"isUndefined":false,"value":null}');
        __flush();
        return;
      }
      re.lastIndex = 0;
      out = input.replace(re, replacement);
    }
    __puts('{"ok":true,"isUndefined":false,"value":');
    __puts(__jsonStringify(out));
    __puts('}');
    __flush();
  } catch (err) {
    const msg = err && typeof err === 'object' && 'message' in err ? __String(err.message) : __String(err);
    __puts('{"ok":false,"kind":"user","message":' + __jsonStringify(msg) + '}');
    __flush();
  }
})();
"#;

const PARSE_DATE_BOOTSTRAP: &str = r#"
(function() {
  const __std = globalThis.std;
  const __in = __std.in;
  const __out = __std.out;
  const __puts = __out.puts.bind(__out);
  const __flush = __out.flush.bind(__out);
  const __readAll = __in.readAsString.bind(__in);
  const __jsonParse = JSON.parse;
  const __jsonStringify = JSON.stringify;
  const __String = String;
  const __global = globalThis;
  const __req = __jsonParse(__readAll());
  delete __global.std;
  delete __global.os;
  delete __global.scriptArgs;
  delete __global.print;
  delete __global.console;
  delete __global.__loadScript;
  delete __global.gc;
  delete __global.bjson;
  delete __global.navigator;
  delete __global.performance;
  delete __global.queueMicrotask;
  delete __global.btoa;
  delete __global.atob;
  delete __global.DOMException;
  delete __global.argv0;
  delete __global.execArgv;
  try {
    const d = new Date(__req.input);
    if (Number.isNaN(d.getTime())) {
      __puts('{"ok":false,"kind":"user","message":"invalid date"}');
    } else {
      __puts('{"ok":true,"isUndefined":false,"value":' + __jsonStringify(d.toISOString()) + '}');
    }
    __flush();
  } catch (err) {
    __puts('{"ok":false,"kind":"user","message":' + __jsonStringify(__String(err)) + '}');
    __flush();
  }
})();
"#;

/// Execute a user-authored `{ kind: "js", source }` transform or dynamic field inside QuickJS/wasmtime.
/// Returns `Ok(None)` when JS evaluates to `undefined`, or `Ok(Some(value))` for JSON-serialized output.
pub async fn run_js_transform(
    source: &str,
    value: Option<&Value>,
    record_source: Option<&Value>,
    timeout_ms: Option<u64>,
    memory_mb: Option<usize>,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<Option<Value>, JsSandboxError> {
    run_js_transform_with_budget(source, value, record_source, timeout_ms, memory_mb, cancel_rx, None).await
}

pub async fn run_js_transform_with_budget(
    source: &str,
    value: Option<&Value>,
    record_source: Option<&Value>,
    timeout_ms: Option<u64>,
    memory_mb: Option<usize>,
    cancel_rx: Option<watch::Receiver<bool>>,
    budget_ctx: Option<(Arc<MemoryBudget>, u64)>,
) -> Result<Option<Value>, JsSandboxError> {
    if source.len() > JS_TRANSFORM_SOURCE_MAX {
        return Err(JsSandboxError::InvalidInput(format!(
            "js transform: source exceeds {JS_TRANSFORM_SOURCE_MAX} chars"
        )));
    }
    let timeout_ms = timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS).max(10);
    let memory_mb = memory_mb.unwrap_or(DEFAULT_MEMORY_MB).max(2);

    let same_value_and_source = match (value, record_source) {
        (Some(v), Some(rs)) => v == rs,
        _ => false,
    };
    let header = serde_json::to_string(&json!({
        "source": source,
        "hasValue": value.is_some(),
        "hasRecordSource": record_source.is_some(),
        "sameValueAndSource": same_value_and_source,
    }))
    .map_err(|_| JsSandboxError::Marshal)?;

    let mut stdin = String::with_capacity(header.len() + 2);
    stdin.push_str(&header);
    stdin.push('\n');
    if let Some(v) = value {
        let v_json = serde_json::to_string(v).map_err(|_| JsSandboxError::Marshal)?;
        stdin.push_str(&v_json);
        stdin.push('\n');
    }
    if !same_value_and_source {
        if let Some(rs) = record_source {
            let rs_json = serde_json::to_string(rs).map_err(|_| JsSandboxError::Marshal)?;
            stdin.push_str(&rs_json);
            stdin.push('\n');
        }
    }

    match exec_qjs_envelope(Work::Transform, JS_TRANSFORM_BOOTSTRAP, stdin.into_bytes(), timeout_ms, memory_mb, cancel_rx, budget_ctx).await? {
        ParsedEnvelope::Undefined => Ok(None),
        ParsedEnvelope::Value(v) => Ok(Some(v)),
        ParsedEnvelope::Err { kind, message } => match kind.as_deref() {
            Some("syntax") => {
                let stripped = message.strip_prefix("SyntaxError: ").unwrap_or(&message);
                Err(JsSandboxError::Syntax(stripped.to_string()))
            }
            Some("timeout") => Err(JsSandboxError::Timeout(timeout_ms)),
            Some("marshal") => Err(JsSandboxError::Marshal),
            _ => Err(JsSandboxError::User(message)),
        },
    }
}

/// Run JS `input.replace(new RegExp(pattern, flags), replacement)` inside the stoppable QuickJS sandbox (B8).
/// Returns `Ok(None)` when `MEASURED_REPLACE` determines the output would exceed `max_output`.
pub async fn run_js_regex_replace(
    input: &str,
    pattern: &str,
    flags: &str,
    replacement: &str,
    measure: bool,
    timeout_ms: u64,
    max_output: usize,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<Option<String>, JsSandboxError> {
    run_js_regex_replace_with_budget(input, pattern, flags, replacement, measure, timeout_ms, max_output, cancel_rx, None).await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_js_regex_replace_with_budget(
    input: &str,
    pattern: &str,
    flags: &str,
    replacement: &str,
    measure: bool,
    timeout_ms: u64,
    max_output: usize,
    cancel_rx: Option<watch::Receiver<bool>>,
    budget_ctx: Option<(Arc<MemoryBudget>, u64)>,
) -> Result<Option<String>, JsSandboxError> {
    let payload = json!({
        "input": input,
        "pattern": pattern,
        "flags": flags,
        "replacement": replacement,
        "maxOutput": max_output,
        "measure": measure,
    });
    let stdin = serde_json::to_string(&payload).map_err(|_| JsSandboxError::Marshal)?;
    match exec_qjs_envelope(Work::Transform, REGEX_REPLACE_BOOTSTRAP, stdin.into_bytes(), timeout_ms, 32, cancel_rx, budget_ctx).await? {
        ParsedEnvelope::Undefined | ParsedEnvelope::Value(Value::Null) => Ok(None),
        ParsedEnvelope::Value(Value::String(s)) => Ok(Some(s)),
        ParsedEnvelope::Value(other) => Ok(Some(other.to_string())),
        ParsedEnvelope::Err { message, .. } => Err(JsSandboxError::User(message)),
    }
}

/// Parse a date string using JavaScript's exact `new Date(input).toISOString()` rules inside QuickJS.
pub async fn run_js_parse_date(
    input: &str,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<String, JsSandboxError> {
    run_js_parse_date_with_budget(input, cancel_rx, None).await
}

pub async fn run_js_parse_date_with_budget(
    input: &str,
    cancel_rx: Option<watch::Receiver<bool>>,
    budget_ctx: Option<(Arc<MemoryBudget>, u64)>,
) -> Result<String, JsSandboxError> {
    let stdin = serde_json::to_string(&json!({ "input": input }))
        .map_err(|_| JsSandboxError::Marshal)?;
    match exec_qjs_envelope(Work::Transform, PARSE_DATE_BOOTSTRAP, stdin.into_bytes(), 100, DEFAULT_MEMORY_MB, cancel_rx, budget_ctx).await? {
        ParsedEnvelope::Value(Value::String(iso)) => Ok(iso),
        ParsedEnvelope::Err { message, .. } => Err(JsSandboxError::User(message)),
        _ => Err(JsSandboxError::User("invalid date".to_string())),
    }
}

/// A library of JavaScript with the script that uses it. Parsing one takes the sandbox 10 to 30 ms, so that happens once
/// for the whole worker: a first sandbox turns the text into the bytecode of this same QuickJS, and every call starts from
/// that in a sandbox of its own.
struct Library {
    text: &'static str,
    bytecode: tokio::sync::OnceCell<Option<Vec<u8>>>,
}

impl Library {
    const fn new(text: &'static str) -> Self {
        Self { text, bytecode: tokio::sync::OnceCell::const_new() }
    }

    /// `None` if it could not be made: then each call parses the text.
    async fn bytecode(&'static self) -> Option<&'static [u8]> {
        let made = self.bytecode.get_or_init(|| async {
            // In a task of its own, so that it comes to its end even if the run that asked first is stopped.
            tokio::spawn(make_bytecode(self.text)).await.ok().flatten()
        });
        made.await.as_deref()
    }

    /// Runs the library's script on `input`.
    async fn run(
        &'static self,
        input: String,
        timeout_ms: u64,
        memory_mb: usize,
        cancel_rx: Option<watch::Receiver<bool>>,
        budget_ctx: Option<(Arc<MemoryBudget>, u64)>,
    ) -> Result<ParsedEnvelope, JsSandboxError> {
        let Some(bytecode) = self.bytecode().await else {
            return exec_qjs_envelope(Work::Library, self.text, input.into_bytes(), timeout_ms, memory_mb, cancel_rx, budget_ctx).await;
        };
        let length = bytecode.len().to_string();
        let mut stdin = Vec::with_capacity(length.len() + 1 + bytecode.len() + input.len());
        stdin.extend_from_slice(length.as_bytes());
        stdin.push(b'\n');
        stdin.extend_from_slice(bytecode);
        stdin.extend_from_slice(input.as_bytes());
        drop(input);
        exec_qjs_envelope(Work::Library, LOAD_BYTECODE, stdin, timeout_ms, memory_mb, cancel_rx, budget_ctx).await
    }
}

/// Reads `<length>\n<bytecode>` and runs it. What follows is for the script of the library.
const LOAD_BYTECODE: &str = r#"(function () {
  const { std, bjson } = globalThis;
  const length = Number(std.in.getline());
  const bytes = new ArrayBuffer(length);
  for (let at = 0; at < length; ) {
    const got = std.in.read(bytes, at, length - at);
    if (got <= 0) throw new Error('the library is cut off');
    at += got;
  }
  std.evalScript(bjson.read(bytes, 0, length, bjson.READ_OBJ_BYTECODE), { eval_function: true });
})();"#;

/// Answers with the bytecode of the script that it reads, in hexadecimal digits.
const MAKE_BYTECODE: &str = r#"(function () {
  const { std, bjson } = globalThis;
  const made = std.evalScript(std.in.readAsString(), { compile_only: true });
  const bytes = new Uint8Array(bjson.write(made, bjson.WRITE_OBJ_BYTECODE));
  let digits = '';
  for (const byte of bytes) digits += (byte < 16 ? '0' : '') + byte.toString(16);
  std.out.puts('{"ok":true,"isUndefined":false,"value":"' + digits + '"}');
  std.out.flush();
})();"#;

async fn make_bytecode(text: &'static str) -> Option<Vec<u8>> {
    match exec_qjs_envelope(Work::Library, MAKE_BYTECODE, text.as_bytes().to_vec(), 10_000, 32, None, None).await {
        Ok(ParsedEnvelope::Value(Value::String(digits))) => hex::decode(digits).ok(),
        _ => None,
    }
}

/// Makes the bytecode of both libraries, so that the first template and the first schema are as fast as the next.
pub async fn warm_libraries() {
    TEMPLATES.bytecode().await;
    SCHEMAS.bytecode().await;
}

/// The library puts itself into `this`, which a module does not have.
static TEMPLATES: Library = Library::new(concat!(
    "(function () {",
    include_str!("../assets/handlebars.min.js"),
    "\n}).call(globalThis);\n",
    include_str!("../assets/template_render.js")
));

/// Renders a Handlebars template. `input` is the JSON that `assets/template_render.js` reads.
pub async fn run_js_template(
    input: String,
    timeout_ms: u64,
    memory_mb: usize,
    cancel_rx: Option<watch::Receiver<bool>>,
    budget_ctx: Option<(Arc<MemoryBudget>, u64)>,
) -> Result<String, JsSandboxError> {
    match TEMPLATES.run(input, timeout_ms, memory_mb, cancel_rx, budget_ctx).await {
        Ok(ParsedEnvelope::Value(Value::String(rendered))) => Ok(rendered),
        Ok(ParsedEnvelope::Err { kind, message }) if kind.as_deref() != Some("memory") => Err(JsSandboxError::User(message)),
        Ok(ParsedEnvelope::Err { .. }) => Err(JsSandboxError::OutOfMemory),
        // The engine itself ran out of it.
        Err(JsSandboxError::User(message)) if message == "out of memory" => Err(JsSandboxError::OutOfMemory),
        Err(JsSandboxError::User(message)) => Err(JsSandboxError::User(format!("Template render failed: {message}"))),
        Ok(_) => Err(JsSandboxError::Worker("sandbox returned an invalid response".to_string())),
        Err(other) => Err(other),
    }
}

/// Ajv makes functions from text, and a module has no `this`.
static SCHEMAS: Library = Library::new(concat!(include_str!("../assets/ajv.min.js"), "\n", include_str!("../assets/schema_validate.js")));

pub enum SchemaCheckError {
    /// What Ajv says about the schema.
    Schema(String),
    Sandbox(JsSandboxError),
}

/// Checks data against a JSON schema. `input` is the JSON that `assets/schema_validate.js` reads; the answer is `{valid, errors}`.
pub async fn run_js_schema_check(
    input: String,
    timeout_ms: u64,
    memory_mb: usize,
    cancel_rx: Option<watch::Receiver<bool>>,
    budget_ctx: Option<(Arc<MemoryBudget>, u64)>,
) -> Result<Value, SchemaCheckError> {
    let sandbox = |error| Err(SchemaCheckError::Sandbox(error));
    match SCHEMAS.run(input, timeout_ms, memory_mb, cancel_rx, budget_ctx).await {
        Ok(ParsedEnvelope::Value(answer)) => Ok(answer),
        Ok(ParsedEnvelope::Err { kind, message }) => match kind.as_deref() {
            Some("memory") => sandbox(JsSandboxError::OutOfMemory),
            Some("user") => Err(SchemaCheckError::Schema(message)),
            _ => sandbox(JsSandboxError::Worker(message)),
        },
        Ok(ParsedEnvelope::Undefined) => sandbox(JsSandboxError::Worker("sandbox returned an invalid response".to_string())),
        Err(JsSandboxError::User(message)) if message == "out of memory" => sandbox(JsSandboxError::OutOfMemory),
        Err(other) => sandbox(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_module_of_the_build_and_the_bytecode_are_in_use() {
        assert!(pool().expect("pool").was_compiled_before, "the worker compiles the sandbox at every start");
        warm_libraries().await;
        for library in [&TEMPLATES, &SCHEMAS] {
            let bytecode = library.bytecode().await.expect("bytecode");
            assert!(bytecode.len() > 50_000, "{}", bytecode.len());
        }
    }

    /// What one call leaves behind must not reach the next, also when both start from the same bytecode.
    #[tokio::test]
    async fn bytecode_and_text_give_the_same_answers() {
        let inputs = [
            r#"{"template":"Order for {{name}}: {{#each items}}[{{@index}} {{this}}]{{/each}} ${{amount}} é 😀","data":{"name":"A & B","items":[1,"x"],"amount":19},"strictMode":true,"partials":{},"maxBytes":10485760}"#,
            r#"{"template":"{{#if}}","data":{},"strictMode":true,"partials":{},"maxBytes":10485760}"#,
            r#"{"template":"{{missing.deep}}","data":{},"strictMode":true,"partials":{},"maxBytes":10485760}"#,
            r#"{"template":"{{> p}}","data":{"v":"<1>"},"strictMode":false,"partials":{"p":"({{v}})"},"maxBytes":10485760}"#,
        ];
        for input in inputs {
            let from_text = exec_qjs_envelope(Work::Library, TEMPLATES.text, input.into(), 5_000, 32, None, None).await;
            for _ in 0..2 {
                let from_bytecode = TEMPLATES.run(input.to_string(), 5_000, 32, None, None).await;
                assert_eq!(format!("{from_bytecode:?}"), format!("{from_text:?}"));
            }
        }
        let input = r#"{"schema":{"type":"object","properties":{"a":{"type":"string","format":"email"}},"required":["b"]},"data":{"a":"x"}}"#;
        let from_text = exec_qjs_envelope(Work::Library, SCHEMAS.text, input.into(), 5_000, 32, None, None).await;
        let from_bytecode = SCHEMAS.run(input.to_string(), 5_000, 32, None, None).await;
        assert!(format!("{from_text:?}").contains("email"), "{from_text:?}");
        assert_eq!(format!("{from_bytecode:?}"), format!("{from_text:?}"));
        let time = Instant::now();
        for _ in 0..20 {
            TEMPLATES.run(inputs[0].to_string(), 5_000, 32, None, None).await.expect("rendered");
        }
        let fast = time.elapsed();
        let time = Instant::now();
        for _ in 0..20 {
            exec_qjs_envelope(Work::Library, TEMPLATES.text, inputs[0].into(), 5_000, 32, None, None).await.expect("rendered");
        }
        println!("TEMPLATE_MS bytecode={:.2} text={:.2}", fast.as_secs_f64() * 50.0, time.elapsed().as_secs_f64() * 50.0);
    }

    #[tokio::test]
    async fn qjs_basic_eval_isolation_and_timeout() {
        let compile_time = warm_js_sandbox().await.expect("warm js sandbox");
        println!("QJS_COMPILE_MS={:.2}", compile_time.as_secs_f64() * 1000.0);

        // Basic eval matching user-flow.json
        let src = json!({ "subtotal": 880, "tax": 68.8 });
        let out = run_js_transform(
            "return value.subtotal;",
            Some(&src),
            Some(&src),
            Some(200),
            Some(8),
            None,
        )
        .await
        .expect("basic js eval");
        assert_eq!(out, Some(json!(880)));

        // Mutation isolation when value == record_source
        let isolated = run_js_transform(
            "value.x = 1; return $source.x === undefined;",
            Some(&src),
            Some(&src),
            Some(200),
            Some(8),
            None,
        )
        .await
        .expect("mutation isolation");
        assert_eq!(isolated, Some(json!(true)));

        // Undefined return
        let undef = run_js_transform("return undefined;", None, None, Some(200), Some(8), None)
            .await
            .expect("undefined eval");
        assert_eq!(undef, None);

        // Host & extra globals removed
        let globals = run_js_transform(
            "return { std: typeof std, os: typeof os, process: typeof process, require: typeof require, scriptArgs: typeof scriptArgs, gc: typeof gc, bjson: typeof bjson, navigator: typeof navigator, performance: typeof performance, queueMicrotask: typeof queueMicrotask, btoa: typeof btoa, atob: typeof atob, DOMException: typeof DOMException, kfVal: typeof __kf_value, kfSrc: typeof __kf_source };",
            None,
            None,
            Some(200),
            Some(8),
            None,
        )
        .await
        .expect("globals check");
        assert_eq!(
            globals,
            Some(json!({
                "std": "undefined",
                "os": "undefined",
                "process": "undefined",
                "require": "undefined",
                "scriptArgs": "undefined",
                "gc": "undefined",
                "bjson": "undefined",
                "navigator": "undefined",
                "performance": "undefined",
                "queueMicrotask": "undefined",
                "btoa": "undefined",
                "atob": "undefined",
                "DOMException": "undefined",
                "kfVal": "undefined",
                "kfSrc": "undefined"
            }))
        );

        // Infinite loop interrupted by per-store epoch timeout
        let t0 = Instant::now();
        let err = run_js_transform("while(true){}", None, None, Some(100), Some(8), None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, JsSandboxError::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
        assert!(t0.elapsed() < Duration::from_secs(2), "timeout took {:?}", t0.elapsed());

        // Syntax error
        let syn = run_js_transform("return {{{;", None, None, Some(200), Some(8), None)
            .await
            .unwrap_err();
        assert!(
            matches!(syn, JsSandboxError::Syntax(_)),
            "expected Syntax, got {syn:?}"
        );

        // Regex replace (B8) with lookbehind & capture group
        let replaced = run_js_regex_replace("a1 b1", "(?<=a)1", "g", "9", false, 200, 10_000_000, None)
            .await
            .expect("regex replace");
        assert_eq!(replaced, Some("a9 b1".to_string()));
    }
}
