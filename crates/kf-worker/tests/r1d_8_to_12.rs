use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_worker::config::WorkerConfig;
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::pg_run_source::PostgresRunSource;
use kf_worker::run_source::{
    ClaimedRun, FinishRunResult, FlowRunRecord, RunSource, RunSourceError, SecretRefRecord,
    TerminalOutcome,
};
use kf_worker::runtime::WorkerRuntime;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

const TEST_TOKEN: &str = "kf-r1d-test-token-do-not-use-in-prod-0123456789";

fn test_redis_url() -> String {
    std::env::var("KF_TEST_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "redis://127.0.0.1:16399".to_string())
}

// ---------------------------------------------------------------------------
// Minimal Postgres v3 wire server helpers (no external DB needed for wire tests)
// ---------------------------------------------------------------------------

async fn pg_send_msg<S: AsyncWriteExt + Unpin>(stream: &mut S, tag: u8, payload: &[u8]) {
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(tag);
    buf.extend_from_slice(&((payload.len() + 4) as i32).to_be_bytes());
    buf.extend_from_slice(payload);
    let _ = stream.write_all(&buf).await;
    let _ = stream.flush().await;
}

async fn pg_send_auth_ok_ready<S: AsyncWriteExt + Unpin>(stream: &mut S) {
    // AuthenticationOk ('R', 0)
    pg_send_msg(stream, b'R', &0i32.to_be_bytes()).await;
    // ReadyForQuery ('Z', 'I')
    pg_send_msg(stream, b'Z', b"I").await;
}

async fn pg_send_error<S: AsyncWriteExt + Unpin>(stream: &mut S, sqlstate: &str, message: &str) {
    let mut p = Vec::new();
    p.push(b'S');
    p.extend_from_slice(b"ERROR\0");
    p.push(b'C');
    p.extend_from_slice(sqlstate.as_bytes());
    p.push(0);
    p.push(b'M');
    p.extend_from_slice(message.as_bytes());
    p.push(0);
    p.push(0);
    pg_send_msg(stream, b'E', &p).await;
    pg_send_msg(stream, b'Z', b"I").await;
}

async fn pg_send_select_bool_true<S: AsyncWriteExt + Unpin>(stream: &mut S) {
    // RowDescription ('T'): 1 column "beat_worker", bool oid=16, len=1, text fmt=0
    let mut td = Vec::new();
    td.extend_from_slice(&1i16.to_be_bytes());
    td.extend_from_slice(b"beat_worker\0");
    td.extend_from_slice(&0i32.to_be_bytes()); // table oid
    td.extend_from_slice(&0i16.to_be_bytes()); // attr num
    td.extend_from_slice(&16i32.to_be_bytes()); // bool oid
    td.extend_from_slice(&1i16.to_be_bytes()); // typlen
    td.extend_from_slice(&(-1i32).to_be_bytes()); // typmod
    td.extend_from_slice(&0i16.to_be_bytes()); // text format
    pg_send_msg(stream, b'T', &td).await;
    // DataRow ('D'): 1 column, len=1, "t"
    let mut dr = Vec::new();
    dr.extend_from_slice(&1i16.to_be_bytes());
    dr.extend_from_slice(&1i32.to_be_bytes());
    dr.push(b't');
    pg_send_msg(stream, b'D', &dr).await;
    pg_send_msg(stream, b'C', b"SELECT 1\0").await;
    pg_send_msg(stream, b'Z', b"I").await;
}

async fn pg_handle_plain_conn<S, F>(mut stream: S, mut on_sync: F)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
    F: FnMut() -> MockPgAction,
{
    // Read initial packet (possible SSLRequest).
    let mut hdr = [0u8; 8];
    if stream.read_exact(&mut hdr).await.is_err() {
        return;
    }
    let len = i32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let code = i32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if len == 8 && code == 80877103 {
        let _ = stream.write_all(b"N").await;
        if stream.read_exact(&mut hdr).await.is_err() {
            return;
        }
        let len2 = i32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if len2 > 8 {
            let mut rest = vec![0u8; len2 - 8];
            if stream.read_exact(&mut rest).await.is_err() {
                return;
            }
        }
    } else if len > 8 {
        let mut rest = vec![0u8; len - 8];
        if stream.read_exact(&mut rest).await.is_err() {
            return;
        }
    }
    pg_send_auth_ok_ready(&mut stream).await;

    // Extended/simple query loop.
    loop {
        let mut tag = [0u8; 1];
        if stream.read_exact(&mut tag).await.is_err() {
            return;
        }
        let mut lbuf = [0u8; 4];
        if stream.read_exact(&mut lbuf).await.is_err() {
            return;
        }
        let mlen = i32::from_be_bytes(lbuf) as usize;
        if mlen < 4 {
            return;
        }
        let mut body = vec![0u8; mlen - 4];
        if !body.is_empty() && stream.read_exact(&mut body).await.is_err() {
            return;
        }
        match tag[0] {
            b'X' => return,
            b'P' => pg_send_msg(&mut stream, b'1', &[]).await,
            b'B' => pg_send_msg(&mut stream, b'2', &[]).await,
            b'D' => {
                // Describe statement ('S') or portal ('P'): answer ParameterDescription/NoData or RowDescription.
                if body.first() == Some(&b'S') {
                    let mut pd = Vec::new();
                    pd.extend_from_slice(&1i16.to_be_bytes());
                    pd.extend_from_slice(&25i32.to_be_bytes()); // text oid
                    pg_send_msg(&mut stream, b't', &pd).await;
                    let mut td = Vec::new();
                    td.extend_from_slice(&1i16.to_be_bytes());
                    td.extend_from_slice(b"beat_worker\0");
                    td.extend_from_slice(&0i32.to_be_bytes());
                    td.extend_from_slice(&0i16.to_be_bytes());
                    td.extend_from_slice(&16i32.to_be_bytes());
                    td.extend_from_slice(&1i16.to_be_bytes());
                    td.extend_from_slice(&(-1i32).to_be_bytes());
                    td.extend_from_slice(&0i16.to_be_bytes());
                    pg_send_msg(&mut stream, b'T', &td).await;
                }
            }
            b'E' => {
                match on_sync() {
                    MockPgAction::True => {
                        let mut dr = Vec::new();
                        dr.extend_from_slice(&1i16.to_be_bytes());
                        dr.extend_from_slice(&1i32.to_be_bytes());
                        dr.push(b't');
                        pg_send_msg(&mut stream, b'D', &dr).await;
                        pg_send_msg(&mut stream, b'C', b"SELECT 1\0").await;
                    }
                    MockPgAction::Hang => {
                        // Silently hang without closing TCP (simulates blackholed PG / failover).
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        return;
                    }
                    MockPgAction::Error(code) => {
                        let mut p = Vec::new();
                        p.push(b'S');
                        p.extend_from_slice(b"ERROR\0");
                        p.push(b'C');
                        p.extend_from_slice(code.as_bytes());
                        p.push(0);
                        p.push(b'M');
                        p.extend_from_slice(b"simulated error\0");
                        p.push(0);
                        pg_send_msg(&mut stream, b'E', &p).await;
                    }
                }
            }
            b'S' => {
                pg_send_msg(&mut stream, b'Z', b"I").await;
            }
            b'Q' => {
                match on_sync() {
                    MockPgAction::True => pg_send_select_bool_true(&mut stream).await,
                    MockPgAction::Hang => {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        return;
                    }
                    MockPgAction::Error(code) => pg_send_error(&mut stream, code, "simulated error").await,
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Copy)]
enum MockPgAction {
    True,
    Hang,
    Error(&'static str),
}

// ---------------------------------------------------------------------------
// Point 8: beat_worker runs on its own task, independent of slow fallback drain
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct BeatCountingSource {
    beats: Arc<AtomicU32>,
}

#[async_trait]
impl RunSource for BeatCountingSource {
    async fn register_worker(&self, _: &str, _: &[String], _: &[String], _: Option<&str>, _: Option<&str>) -> Result<(), RunSourceError> {
        Ok(())
    }
    async fn beat_worker(&self, _: &str) -> Result<bool, RunSourceError> {
        self.beats.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }
    async fn claim_next_run(&self, _: &str, _: &str, _: &str, _: &str) -> Result<Option<ClaimedRun>, RunSourceError> {
        Ok(None)
    }
    async fn claimed_run(&self, _: &str, _: &str) -> Result<Option<ClaimedRun>, RunSourceError> {
        Ok(None)
    }
    async fn load_run(&self, _: &str, _: &str) -> Result<Option<FlowRunRecord>, RunSourceError> {
        Ok(None)
    }
    async fn get_secret_refs(&self, _: &str, _: &str, _: &[String]) -> Result<Vec<SecretRefRecord>, RunSourceError> {
        Ok(vec![])
    }
    async fn get_platform_setting(&self, _: &str) -> Result<Option<String>, RunSourceError> {
        Ok(None)
    }
    async fn times_lost(&self, _: &str, _: &str) -> Result<u32, RunSourceError> {
        Ok(0)
    }
    async fn record_first_write(&self, _: &str, _: &str, _: bool) -> Result<bool, RunSourceError> {
        Ok(true)
    }
    async fn record_stop(&self, _: &[(String, String)]) -> Result<u64, RunSourceError> {
        Ok(0)
    }
    async fn heartbeat(&self, _: &str, _: &str) -> Result<bool, RunSourceError> {
        Ok(true)
    }
    async fn persist_vertex_config_hashes(&self, _: &str, _: &str, _: &BTreeMap<String, String>) -> Result<bool, RunSourceError> {
        Ok(true)
    }
    async fn finish_run(&self, _: TerminalOutcome) -> Result<Option<FinishRunResult>, RunSourceError> {
        Ok(None)
    }
    async fn reset_for_retry(&self, _: &str, _: &str, _: Option<Value>, _: u64, _: u64) -> Result<Option<u32>, RunSourceError> {
        Ok(None)
    }
    async fn give_back_run(&self, _: &str, _: &str, _: bool) -> Result<bool, RunSourceError> {
        Ok(false)
    }
}

async fn start_slow_svc() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                            .body(Full::new(Bytes::from("{}")))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn r1d_8_beat_worker_fires_independently_of_slow_fallback_drain() {
    let svc_url = start_slow_svc().await;
    let term_dir = std::env::temp_dir().join(format!("kf-r1d8-term-{}", Uuid::new_v4()));
    let art_dir = std::env::temp_dir().join(format!("kf-r1d8-art-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&term_dir).unwrap();
    std::fs::create_dir_all(&art_dir).unwrap();
    std::fs::write(
        term_dir.join("001.json"),
        json!({
            "flowRunId": Uuid::new_v4().to_string(),
            "body": { "organizationId": "o", "flowId": "f", "status": "SUCCEEDED", "finishedAt": "2026-12-31T00:00:00.000Z" }
        })
        .to_string(),
    )
    .unwrap();

    let redis = test_redis_url();
    let cfg = WorkerConfig::from_lookup(|k| match k {
        "REDIS_URL" => Some(redis.clone()),
        "SVC_INTERNAL_URL" => Some(svc_url.clone()),
        "SVC_INTERNAL_TOKEN" => Some(TEST_TOKEN.to_string()),
        "TERMINAL_FALLBACK_DIR" => Some(term_dir.to_string_lossy().to_string()),
        "ARTIFACT_FALLBACK_DIR" => Some(art_dir.to_string_lossy().to_string()),
        "WORKER_POLL_INTERVAL_MS" => Some("500".to_string()),
        "WORKER_BEAT_INTERVAL_MS" => Some("40".to_string()),
        _ => None,
    })
    .unwrap();
    let beats = Arc::new(AtomicU32::new(0));
    let src = Arc::new(BeatCountingSource {
        beats: Arc::clone(&beats),
    });
    let log = WorkerLogger::with_sink("r1d8:1".to_string(), Arc::new(MemoryLogSink::new()));
    let mut rt = WorkerRuntime::start(cfg, src, log).await.unwrap();

    tokio::time::sleep(Duration::from_millis(220)).await;
    let count = beats.load(Ordering::SeqCst);
    rt.shutdown().await;
    let _ = std::fs::remove_dir_all(&term_dir);
    let _ = std::fs::remove_dir_all(&art_dir);
    assert!(
        count >= 2,
        "R1d.8: expected independent beat_worker task to beat >=2 times in 220ms (got {count})"
    );
}

// ---------------------------------------------------------------------------
// Point 9: query timeout & dead-connection eviction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r1d_9_silent_database_times_out_and_replaces_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_num = Arc::new(AtomicUsize::new(0));
    let cn = Arc::clone(&conn_num);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let n = cn.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let action = if n == 0 {
                    MockPgAction::Hang
                } else {
                    MockPgAction::True
                };
                pg_handle_plain_conn(stream, move || action).await;
            });
        }
    });

    let url = format!("postgres://u:p@127.0.0.1:{}/db?sslmode=disable", addr.port());
    let opts = kf_worker::pg_run_source::PgPoolOptions {
        pool_size: 1, // ensure the exact wedged slot is evicted and replaced!
        client_query_timeout: Duration::from_millis(250),
        ..Default::default()
    };
    let pg = PostgresRunSource::new_with_options(url, opts).unwrap();

    let res = tokio::time::timeout(Duration::from_millis(1200), pg.beat_worker("w1")).await;
    assert!(
        res.is_ok(),
        "R1d.9: PostgresRunSource::beat_worker hung forever on silent DB without client timeout"
    );
    let first = res.unwrap();
    assert!(
        matches!(first, Err(RunSourceError::TransientAway(_))),
        "expected TransientAway on timed-out query, got {first:?}"
    );
    let second = pg.beat_worker("w1").await;
    assert_eq!(second.unwrap(), true, "second call must replace wedged connection and succeed");
}

// ---------------------------------------------------------------------------
// Point 10: lost claim asks claimed_run repeatedly until answered
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum FlakyMode {
    RetryTransientThenSome,
    NoneThenWaitThenSome,
    UnreadableThenSome,
    LostDuringShutdownHandBack,
}

#[derive(Clone)]
struct FlakyClaimSource {
    mode: FlakyMode,
    claim_calls: Arc<AtomicU32>,
    claimed_calls: Arc<AtomicU32>,
    claimed_nonce: Arc<Mutex<Option<String>>>,
    loaded: Arc<AtomicBool>,
    gave_back: Arc<AtomicBool>,
    claim_started: Arc<tokio::sync::Notify>,
    allow_shutdown_answer: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl RunSource for FlakyClaimSource {
    async fn register_worker(&self, _: &str, _: &[String], _: &[String], _: Option<&str>, _: Option<&str>) -> Result<(), RunSourceError> {
        Ok(())
    }
    async fn beat_worker(&self, _: &str) -> Result<bool, RunSourceError> {
        Ok(true)
    }
    async fn claim_next_run(&self, _: &str, _: &str, _: &str, nonce: &str) -> Result<Option<ClaimedRun>, RunSourceError> {
        let c = self.claim_calls.fetch_add(1, Ordering::SeqCst);
        if c == 0 {
            *self.claimed_nonce.lock().unwrap() = Some(nonce.to_string());
            self.claim_started.notify_waiters();
            return match self.mode {
                FlakyMode::UnreadableThenSome => {
                    Err(RunSourceError::UnreadableAnswer("bad json".to_string()))
                }
                FlakyMode::LostDuringShutdownHandBack => {
                    self.allow_shutdown_answer.notified().await;
                    Err(RunSourceError::TransientAway("lost during shutdown".to_string()))
                }
                _ => Err(RunSourceError::TransientAway("answer lost".to_string())),
            };
        }
        Ok(None)
    }
    async fn claimed_run(&self, _: &str, nonce: &str) -> Result<Option<ClaimedRun>, RunSourceError> {
        let c = self.claimed_calls.fetch_add(1, Ordering::SeqCst);
        let saved = self.claimed_nonce.lock().unwrap().clone();
        if saved.as_deref() != Some(nonce) {
            return Ok(None);
        }
        let mk = || ClaimedRun {
            flow_run_id: "01a00000-0000-7000-8000-000000000010".to_string(),
            organization_id: "org-10".to_string(),
            flow_id: "flow-10".to_string(),
            tier: "DEFAULT".to_string(),
            attempt: 1,
            enqueue_nonce: nonce.to_string(),
            started_at: None,
        };
        match self.mode {
            FlakyMode::RetryTransientThenSome => {
                if c < 2 {
                    Err(RunSourceError::TransientAway("still away".to_string()))
                } else {
                    Ok(Some(mk()))
                }
            }
            FlakyMode::NoneThenWaitThenSome => {
                if c == 0 {
                    Ok(None)
                } else {
                    Ok(Some(mk()))
                }
            }
            FlakyMode::UnreadableThenSome => Ok(Some(mk())),
            FlakyMode::LostDuringShutdownHandBack => {
                if c == 0 {
                    Err(RunSourceError::TransientAway("briefly away".to_string()))
                } else {
                    Ok(Some(mk()))
                }
            }
        }
    }
    async fn load_run(&self, id: &str, nonce: &str) -> Result<Option<FlowRunRecord>, RunSourceError> {
        self.loaded.store(true, Ordering::SeqCst);
        Ok(Some(FlowRunRecord {
            flow_run_id: id.to_string(),
            organization_id: "org-10".to_string(),
            flow_id: "flow-10".to_string(),
            flow_name: Some("flaky".to_string()),
            status: "RUNNING".to_string(),
            attempt: 1,
            max_retries: 1,
            auto_retry: false,
            inputs: json!({}),
            flow_snapshot: json!({ "nodes": [], "edges": [] }),
            timeout_seconds: Some(10),
            actor_user_id: None,
            session_id: None,
            principal_id: None,
            kind: None,
            target_vertex_id: None,
            seed_outputs: None,
            parent_flow_run_id: None,
            enqueue_nonce: nonce.to_string(),
            execution_target_agent_id: None,
            organization_is_active: Some(true),
            prepared_steps: None,
            prepared_graph: None,
            cancel_requested_at: None,
        }))
    }
    async fn get_secret_refs(&self, _: &str, _: &str, _: &[String]) -> Result<Vec<SecretRefRecord>, RunSourceError> {
        Ok(vec![])
    }
    async fn get_platform_setting(&self, _: &str) -> Result<Option<String>, RunSourceError> {
        Ok(None)
    }
    async fn times_lost(&self, _: &str, _: &str) -> Result<u32, RunSourceError> {
        Ok(0)
    }
    async fn record_first_write(&self, _: &str, _: &str, _: bool) -> Result<bool, RunSourceError> {
        Ok(true)
    }
    async fn record_stop(&self, _: &[(String, String)]) -> Result<u64, RunSourceError> {
        Ok(0)
    }
    async fn heartbeat(&self, _: &str, _: &str) -> Result<bool, RunSourceError> {
        Ok(true)
    }
    async fn persist_vertex_config_hashes(&self, _: &str, _: &str, _: &BTreeMap<String, String>) -> Result<bool, RunSourceError> {
        Ok(true)
    }
    async fn finish_run(&self, _: TerminalOutcome) -> Result<Option<FinishRunResult>, RunSourceError> {
        Ok(Some(FinishRunResult {
            organization_id: "org-10".to_string(),
            flow_id: "flow-10".to_string(),
            finished_at: "2026-12-31T00:00:00.000Z".to_string(),
        }))
    }
    async fn reset_for_retry(&self, _: &str, _: &str, _: Option<Value>, _: u64, _: u64) -> Result<Option<u32>, RunSourceError> {
        Ok(None)
    }
    async fn give_back_run(&self, _: &str, _: &str, _: bool) -> Result<bool, RunSourceError> {
        self.gave_back.store(true, Ordering::SeqCst);
        Ok(true)
    }
}

fn new_flaky(mode: FlakyMode) -> Arc<FlakyClaimSource> {
    Arc::new(FlakyClaimSource {
        mode,
        claim_calls: Arc::new(AtomicU32::new(0)),
        claimed_calls: Arc::new(AtomicU32::new(0)),
        claimed_nonce: Arc::new(Mutex::new(None)),
        loaded: Arc::new(AtomicBool::new(false)),
        gave_back: Arc::new(AtomicBool::new(false)),
        claim_started: Arc::new(tokio::sync::Notify::new()),
        allow_shutdown_answer: Arc::new(tokio::sync::Notify::new()),
    })
}

fn flaky_cfg() -> WorkerConfig {
    let redis = test_redis_url();
    WorkerConfig::from_lookup(|k| match k {
        "REDIS_URL" => Some(redis.clone()),
        "WORKER_POLL_INTERVAL_MS" => Some("50".to_string()),
        "WORKER_CLAIM_STILL_ON_ITS_WAY_MS" => Some("60".to_string()),
        "WORKER_CLAIM_LAST_ANSWER_MS" => Some("800".to_string()),
        _ => None,
    })
    .unwrap()
}

#[tokio::test]
async fn r1d_10_lost_claim_retries_claimed_run_until_answered() {
    // (a) TransientAway on claim + 2x TransientAway on claimed_run -> recovers on 3rd.
    // (b) Ok(None) first -> waits STILL_ON_ITS_WAY_MS -> Ok(Some) second -> recovers.
    // (c) UnreadableAnswer on claim -> asks claimed_run -> recovers.
    for (label, mode) in [
        ("retry_transient", FlakyMode::RetryTransientThenSome),
        ("none_then_wait_then_some", FlakyMode::NoneThenWaitThenSome),
        ("unreadable_answer", FlakyMode::UnreadableThenSome),
    ] {
        let src = new_flaky(mode);
        let log = WorkerLogger::with_sink(format!("r1d10-{label}"), Arc::new(MemoryLogSink::new()));
        let mut rt = WorkerRuntime::start(flaky_cfg(), src.clone(), log).await.unwrap();
        let mut recovered = false;
        for _ in 0..40 {
            if src.loaded.load(Ordering::SeqCst) {
                recovered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        rt.shutdown().await;
        assert!(
            recovered,
            "R1d.10 ({label}): worker must recover lost claim (claimed_calls={})",
            src.claimed_calls.load(Ordering::SeqCst)
        );
    }

    // (d) Shutdown fires while claim is in flight -> asks within LAST_ANSWER_MS, hands back without running.
    let src_d = new_flaky(FlakyMode::LostDuringShutdownHandBack);
    let log_d = WorkerLogger::with_sink("r1d10-shutdown".to_string(), Arc::new(MemoryLogSink::new()));
    let mut rt_d = WorkerRuntime::start(flaky_cfg(), src_d.clone(), log_d).await.unwrap();
    src_d.claim_started.notified().await;
    let notify_ans = Arc::clone(&src_d.allow_shutdown_answer);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        notify_ans.notify_waiters();
    });
    rt_d.shutdown().await;
    assert!(!src_d.loaded.load(Ordering::SeqCst), "R1d.10 (d): must NOT execute claim arriving after stop");
    assert!(src_d.gave_back.load(Ordering::SeqCst), "R1d.10 (d): must give_back_run claim arriving after stop");
}

// ---------------------------------------------------------------------------
// Point 11: databaseIsAway uses io::Error source() and exact SQLSTATE list
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r1d_11_dns_failure_and_sqlstates_match_database_is_away() {
    // DNS lookup failure must be TransientAway (via std::io::Error in source()), NOT Other.
    let dns_pg = PostgresRunSource::new(
        "postgres://u:p@nonexistent.invalid.kf.test:5432/db?sslmode=disable",
    )
    .unwrap();
    let dns_err = dns_pg.beat_worker("w1").await.unwrap_err();
    assert!(
        matches!(dns_err, RunSourceError::TransientAway(_)),
        "R1d.11: DNS lookup failure must be TransientAway, got: {dns_err:?}"
    );

    // Exact databaseIsAway.ts SQLSTATE matrix over real wire responses.
    let cases = [
        ("08000", true),
        ("08006", true),
        ("53100", true),
        ("53300", true),
        ("57P01", true),
        ("57P02", true),
        ("57P03", true),
        ("25006", true),
        ("40P01", false), // deadlock is NOT database-away
        ("40001", false), // serialization failure is NOT database-away
        ("55P03", false), // lock_not_available is NOT database-away
        ("42501", false),
        ("22P02", false),
    ];
    for (sqlstate, expect_away) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                pg_handle_plain_conn(stream, move || MockPgAction::Error(sqlstate)).await;
            }
        });
        let url = format!("postgres://u:p@127.0.0.1:{}/db?sslmode=disable", addr.port());
        let pg = PostgresRunSource::new(url).unwrap();
        let err = pg.beat_worker("w1").await.unwrap_err();
        assert_eq!(
            err.is_transient_away(),
            expect_away,
            "R1d.11: SQLSTATE {sqlstate} expected is_transient_away={expect_away}, got {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Point 12: custom TLS CA via sslrootcert / PGSSLROOTCERT / NODE_EXTRA_CA_CERTS
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r1d_12_custom_tls_ca_support() {
    let dir = std::env::temp_dir().join(format!("kf-r1d12-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_key = dir.join("ca.key");
    let ca_pem = dir.join("ca.pem");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_pem = dir.join("srv.pem");
    let ext_cnf = dir.join("ext.cnf");
    std::fs::write(&ext_cnf, "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();

    let ok = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", ca_key.to_str().unwrap(),
            "-out", ca_pem.to_str().unwrap(),
            "-days", "2", "-subj", "/CN=kf-r1d12-ca",
        ])
        .status()
        .unwrap()
        .success();
    assert!(ok, "openssl CA generation failed");
    let ok2 = Command::new("openssl")
        .args([
            "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", srv_key.to_str().unwrap(),
            "-out", srv_csr.to_str().unwrap(),
            "-subj", "/CN=localhost",
        ])
        .status()
        .unwrap()
        .success();
    assert!(ok2, "openssl server CSR failed");
    let ok3 = Command::new("openssl")
        .args([
            "x509", "-req", "-in", srv_csr.to_str().unwrap(),
            "-CA", ca_pem.to_str().unwrap(),
            "-CAkey", ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out", srv_pem.to_str().unwrap(),
            "-days", "2",
            "-extfile", ext_cnf.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success();
    assert!(ok3, "openssl server cert sign failed");

    use rustls::pki_types::pem::PemObject;
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_file_iter(&srv_pem)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&srv_key).unwrap();
    let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 8];
                if tcp.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let code = i32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                if code == 80877103 {
                    let _ = tcp.write_all(b"S").await;
                    let Ok(tls) = acc.accept(tcp).await else { return };
                    let mut tls = tls;
                    let mut start_hdr = [0u8; 8];
                    if tls.read_exact(&mut start_hdr).await.is_err() {
                        return;
                    }
                    let slen = i32::from_be_bytes([start_hdr[0], start_hdr[1], start_hdr[2], start_hdr[3]]) as usize;
                    if slen > 8 {
                        let mut rest = vec![0u8; slen - 8];
                        if tls.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                    }
                    pg_send_auth_ok_ready(&mut tls).await;
                    loop {
                        let mut tag = [0u8; 1];
                        if tls.read_exact(&mut tag).await.is_err() {
                            return;
                        }
                        let mut lbuf = [0u8; 4];
                        if tls.read_exact(&mut lbuf).await.is_err() {
                            return;
                        }
                        let mlen = i32::from_be_bytes(lbuf) as usize;
                        let mut body = vec![0u8; mlen.saturating_sub(4)];
                        if !body.is_empty() && tls.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        match tag[0] {
                            b'X' => return,
                            b'P' => pg_send_msg(&mut tls, b'1', &[]).await,
                            b'B' => pg_send_msg(&mut tls, b'2', &[]).await,
                            b'D' => {
                                if body.first() == Some(&b'S') {
                                    let mut pd = Vec::new();
                                    pd.extend_from_slice(&1i16.to_be_bytes());
                                    pd.extend_from_slice(&25i32.to_be_bytes());
                                    pg_send_msg(&mut tls, b't', &pd).await;
                                    let mut td = Vec::new();
                                    td.extend_from_slice(&1i16.to_be_bytes());
                                    td.extend_from_slice(b"beat_worker\0");
                                    td.extend_from_slice(&0i32.to_be_bytes());
                                    td.extend_from_slice(&0i16.to_be_bytes());
                                    td.extend_from_slice(&16i32.to_be_bytes());
                                    td.extend_from_slice(&1i16.to_be_bytes());
                                    td.extend_from_slice(&(-1i32).to_be_bytes());
                                    td.extend_from_slice(&0i16.to_be_bytes());
                                    pg_send_msg(&mut tls, b'T', &td).await;
                                }
                            }
                            b'E' => {
                                let mut dr = Vec::new();
                                dr.extend_from_slice(&1i16.to_be_bytes());
                                dr.extend_from_slice(&1i32.to_be_bytes());
                                dr.push(b't');
                                pg_send_msg(&mut tls, b'D', &dr).await;
                                pg_send_msg(&mut tls, b'C', b"SELECT 1\0").await;
                            }
                            b'S' => pg_send_msg(&mut tls, b'Z', b"I").await,
                            _ => {}
                        }
                    }
                }
            });
        }
    });

    // Without custom CA: rejected as Other (not TransientAway).
    let no_ca_url = format!("postgres://u:p@localhost:{}/db?sslmode=verify-full", addr.port());
    let pg_no_ca = PostgresRunSource::new(&no_ca_url).unwrap();
    let err_no_ca = pg_no_ca.beat_worker("w1").await.unwrap_err();
    assert!(
        matches!(err_no_ca, RunSourceError::Other(_)),
        "without custom CA, unknown cert must fail as Other, got {err_no_ca:?}"
    );

    // B. With ?sslrootcert=<ca.pem>: must succeed!
    let ca_str = ca_pem.to_str().unwrap();
    let with_ca_url = format!(
        "postgres://u:p@localhost:{}/db?sslmode=verify-full&sslrootcert={ca_str}",
        addr.port()
    );
    let pg_with_ca = PostgresRunSource::new(with_ca_url).unwrap();
    let ok_b = pg_with_ca.beat_worker("w1").await;

    // C. With PGSSLROOTCERT=<ca.pem>: must succeed!
    let pg_c = PostgresRunSource::new_with_options(
        no_ca_url.clone(),
        kf_worker::pg_run_source::PgPoolOptions {
            pg_ssl_root_cert: Some(ca_str.to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let ok_c = pg_c.beat_worker("w1").await;

    // D. With NODE_EXTRA_CA_CERTS=<ca.pem>: must succeed!
    let pg_d = PostgresRunSource::new_with_options(
        no_ca_url,
        kf_worker::pg_run_source::PgPoolOptions {
            node_extra_ca_certs: Some(ca_str.to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let ok_d = pg_d.beat_worker("w1").await;

    // E. With nonexistent sslrootcert: fails loudly at construction!
    let bad_ca = PostgresRunSource::new(format!(
        "postgres://u:p@localhost:{}/db?sslmode=verify-full&sslrootcert=/nonexistent/kf-ca.pem",
        addr.port()
    ));

    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(ok_b.unwrap(), true, "R1d.12 B: sslrootcert custom CA must succeed");
    assert_eq!(ok_c.unwrap(), true, "R1d.12 C: PGSSLROOTCERT custom CA must succeed");
    assert_eq!(ok_d.unwrap(), true, "R1d.12 D: NODE_EXTRA_CA_CERTS custom CA must succeed");
    assert!(bad_ca.is_err(), "R1d.12 E: nonexistent sslrootcert must fail at construction");
}
