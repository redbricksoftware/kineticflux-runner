use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kf_worker::config::WorkerConfig;
use kf_worker::handler::{handle_claimed_run, HandlerDeps};
use kf_worker::lifecycle::{RunningAttempts, WorkerEnd};
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::pg_run_source::PostgresRunSource;
use kf_worker::redis_runtime::{CancelSubscriber, RedisHandle};
use kf_worker::run_source::{
    ClaimedRun, FinishRunResult, FlowRunRecord, InMemoryRunSource, RunSource, RunSourceError,
    SecretRefRecord, TerminalErrorBody, TerminalOutcome,
};
use kf_worker::snapshot::{is_storable_unchanged, sanitize_pg_text, with_storable_text};
use kf_worker::svc_client::{ConnectorInstanceResolver, SvcInternalClient};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};
use tokio_postgres::NoTls;
use uuid::Uuid;

fn pg_admin_url() -> String {
    std::env::var("KF_TEST_PG_ADMIN_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            "postgres://kf_admin:kf_admin_pw@127.0.0.1:15432/kf_d2_test?sslmode=disable".to_string()
        })
}

fn pg_worker_url() -> String {
    std::env::var("KF_TEST_PG_WORKER_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            "postgres://kf_worker_user:kf_worker_pw@127.0.0.1:15432/kf_d2_test?sslmode=disable"
                .to_string()
        })
}

fn redis_url() -> String {
    std::env::var("KF_TEST_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "redis://127.0.0.1:16399".to_string())
}

fn base_config() -> WorkerConfig {
    let map = HashMap::from([
        ("INTERNAL_SERVICE_TOKEN".to_string(), "test-internal-token-32-chars-min!".to_string()),
        ("SVC_INTERNAL_URL".to_string(), "http://127.0.0.1:19999".to_string()),
        ("REDIS_URL".to_string(), redis_url()),
        ("TERMINAL_FALLBACK_DIR".to_string(), "/tmp/kf-a2-j31p1-term".to_string()),
        ("ARTIFACT_FALLBACK_DIR".to_string(), "/tmp/kf-a2-j31p1-art".to_string()),
    ]);
    let mut cfg = WorkerConfig::from_lookup(|k| map.get(k).cloned()).expect("base config");
    cfg.allow_insecure_http = true;
    cfg.allow_private_ips = true;
    cfg.heartbeat_interval_s = 1;
    cfg.abort_grace_ms = 120;
    cfg
}

fn make_deps(
    run_source: Arc<dyn RunSource>,
    cut_off_rx: watch::Receiver<Option<WorkerEnd>>,
) -> (HandlerDeps, Arc<MemoryLogSink>) {
    let sink = Arc::new(MemoryLogSink::default());
    let log = WorkerLogger::with_sink("j31-worker:1".to_string(), sink.clone());
    let redis = RedisHandle::new(&redis_url(), 2000);
    let cancel_subscriber =
        CancelSubscriber::start(redis, "kf:j31:cancel:".to_string(), log.clone());
    let deps = HandlerDeps {
        config: base_config(),
        worker_id: "j31-worker:1".to_string(),
        log,
        metrics: WorkerMetrics::new(4),
        run_source,
        svc_client: None,
        connector_resolver: None,
        terminal_notifier: None,
        event_emitter: None,
        cancel_subscriber,
        running_attempts: RunningAttempts::new(),
        cut_off_rx,
        artifact_store: None,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        rate_limiter: None,
        manifest_secret_inputs: None,
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };
    (deps, sink)
}

async fn connect_admin() -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(&pg_admin_url(), NoTls)
        .await
        .expect("connect admin postgres (kf-ext-a2-pg)");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

async fn seed_running_run(
    admin: &tokio_postgres::Client,
    pg: &PostgresRunSource,
    worker_id: &str,
    snapshot: Value,
) -> ClaimedRun {
    let steps = kf_engine::engine::supported_step_specs();
    pg.register_worker(
        worker_id,
        &["HIGH".to_string(), "DEFAULT".to_string(), "LOW".to_string()],
        &steps,
        Some("0.1.0"),
        Some(worker_id),
    )
    .await
    .expect("register worker");
    let org_id: Uuid = admin
        .query_one(
            r#"INSERT INTO organizations (name, slug, "runsMaxConcurrent", "isActive")
               VALUES ('j31-org', gen_random_uuid()::text, 5, true)
               RETURNING "organizationId""#,
            &[],
        )
        .await
        .expect("insert org")
        .get(0);
    let flow_id: Uuid = admin
        .query_one(
            r#"INSERT INTO flows ("organizationId", name) VALUES ($1, 'j31-flow') RETURNING "flowId""#,
            &[&org_id],
        )
        .await
        .expect("insert flow")
        .get(0);
    let _run_id: Uuid = admin
        .query_one(
            r#"INSERT INTO flow_runs (
                 "organizationId", "flowId", status, "triggeredBy", "priorityTier",
                 "flowSnapshot", inputs, "enqueueNonce", "stepSetId", attempt, "enqueuedAt"
               )
               VALUES ($1, $2, 'QUEUED', 'API', 'DEFAULT'::public.run_priority_tier_enum,
                       $3::jsonb, '{}'::jsonb, gen_random_uuid(),
                       runner_v1.step_set(ARRAY['generic.webhook_trigger@1']::text[]), 1, now())
               RETURNING "flowRunId""#,
            &[&org_id, &flow_id, &snapshot],
        )
        .await
        .expect("insert queued run")
        .get(0);
    let nonce = Uuid::new_v4().to_string();
    pg.claim_next_run(worker_id, "0.1.0", worker_id, &nonce)
        .await
        .expect("claim_next_run")
        .expect("expected a claimed run")
}

#[test]
fn with_storable_text_handles_deep_nesting_and_nul() {
    let mut deep = json!("leaf\0text");
    for _ in 0..200 {
        deep = json!({ "k\0": [deep] });
    }
    assert!(!is_storable_unchanged(&deep));
    let cleaned = with_storable_text(&deep);
    assert!(is_storable_unchanged(&cleaned));
    assert_eq!(sanitize_pg_text("a\0b\0c"), "a\u{FFFD}b\u{FFFD}c");
}

#[tokio::test]
async fn pg_finish_run_and_reset_for_retry_sanitize_nul_bytes() {
    let admin = connect_admin().await;
    let pg = PostgresRunSource::new(pg_worker_url()).expect("PostgresRunSource");
    let worker_id = format!("j31-nul-{}", Uuid::new_v4());

    // 1. finish_run with NUL in result key/value & error message succeeds and stores U+FFFD.
    let c1 = seed_running_run(&admin, &pg, &worker_id, json!({"nodes": [], "edges": []})).await;
    let fin = pg
        .finish_run(TerminalOutcome {
            flow_run_id: c1.flow_run_id.clone(),
            enqueue_nonce: c1.enqueue_nonce.clone(),
            status: "FAILED".to_string(),
            finished_at: "2027-01-01T00:00:00.000Z".to_string(),
            result: Some(json!({ "bad\0key": "hello\0world" })),
            error: Some(TerminalErrorBody::simple("Boom", "err\0msg")),
            kept_compute_ms: 0,
            ended_ms_ago: 0,
        })
        .await
        .expect("finish_run must succeed after NUL sanitization")
        .expect("finish_run must return Some");
    assert!(!fin.organization_id.is_empty());

    let row = admin
        .query_one(
            r#"SELECT status::text, result::text, error::text FROM flow_runs WHERE "flowRunId" = $1::uuid"#,
            &[&Uuid::parse_str(&c1.flow_run_id).unwrap()],
        )
        .await
        .expect("select finished run");
    let status: String = row.get(0);
    let res_text: String = row.get(1);
    let err_text: String = row.get(2);
    assert_eq!(status, "FAILED");
    assert!(res_text.contains("bad\u{FFFD}key") && res_text.contains("hello\u{FFFD}world"), "{res_text}");
    assert!(err_text.contains("err\u{FFFD}msg"), "{err_text}");

    // 2. reset_for_retry with NUL in seed_outputs succeeds and stores U+FFFD.
    let c2 = seed_running_run(&admin, &pg, &worker_id, json!({"nodes": [], "edges": []})).await;
    let next = pg
        .reset_for_retry(
            &c2.flow_run_id,
            &c2.enqueue_nonce,
            Some(json!({ "v1": { "out\0": "val\0x" } })),
            1000,
            5,
        )
        .await
        .expect("reset_for_retry must succeed after NUL sanitization");
    assert!(next.is_some(), "expected retry attempt number");

    let seed_row = admin
        .query_one(
            r#"SELECT "seedOutputs"::text FROM flow_runs WHERE "flowRunId" = $1::uuid"#,
            &[&Uuid::parse_str(&c2.flow_run_id).unwrap()],
        )
        .await
        .expect("select seedOutputs");
    let seed_text: String = seed_row.get(0);
    assert!(seed_text.contains("out\u{FFFD}") && seed_text.contains("val\u{FFFD}x"), "{seed_text}");

    // 3. persist_vertex_config_hashes with NUL succeeds.
    let c3 = seed_running_run(&admin, &pg, &worker_id, json!({"nodes": [], "edges": []})).await;
    let mut hashes = BTreeMap::new();
    hashes.insert("v1\0".to_string(), "hash\0val".to_string());
    let ok = pg
        .persist_vertex_config_hashes(&c3.flow_run_id, &c3.enqueue_nonce, &hashes)
        .await
        .expect("persist_vertex_config_hashes must sanitize NUL");
    assert!(ok);
}

#[tokio::test]
async fn pg_finish_run_refusal_falls_back_to_small_error() {
    let admin = connect_admin().await;
    let pg = PostgresRunSource::new(pg_worker_url()).expect("PostgresRunSource");
    let worker_id = format!("j31-refuse-{}", Uuid::new_v4());
    let c = seed_running_run(&admin, &pg, &worker_id, json!({"nodes": [], "edges": []})).await;

    // Install a scoped temporary trigger that rejects payloads containing our marker.
    admin
        .batch_execute(
            r#"
            CREATE OR REPLACE FUNCTION pg_temp_j31_refuse_fn() RETURNS trigger AS $$
            BEGIN
                IF NEW.result IS NOT NULL AND NEW.result::text LIKE '%__FORCE_PG_REFUSE__%' THEN
                    RAISE EXCEPTION 'simulated non-transient jsonb refusal' USING ERRCODE = '22023';
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
            DROP TRIGGER IF EXISTS j31_refuse_trg ON flow_runs;
            CREATE TRIGGER j31_refuse_trg
                BEFORE UPDATE ON flow_runs
                FOR EACH ROW EXECUTE FUNCTION pg_temp_j31_refuse_fn();
            "#,
        )
        .await
        .expect("create temporary refusal trigger");

    let fin = pg
        .finish_run(TerminalOutcome {
            flow_run_id: c.flow_run_id.clone(),
            enqueue_nonce: c.enqueue_nonce.clone(),
            status: "SUCCEEDED".to_string(),
            finished_at: "2027-01-01T00:00:00.000Z".to_string(),
            result: Some(json!({ "marker": "__FORCE_PG_REFUSE__" })),
            error: None,
            kept_compute_ms: 0,
            ended_ms_ago: 0,
        })
        .await;

    // Always drop the temporary trigger immediately before asserting.
    let _ = admin
        .batch_execute(
            r#"DROP TRIGGER IF EXISTS j31_refuse_trg ON flow_runs; DROP FUNCTION IF EXISTS pg_temp_j31_refuse_fn();"#,
        )
        .await;

    let fin = fin
        .expect("finish_run must recover via compact PersistError fallback")
        .expect("finish_run must return Some");
    assert!(!fin.organization_id.is_empty());

    let row = admin
        .query_one(
            r#"SELECT status::text, result, error::text FROM flow_runs WHERE "flowRunId" = $1::uuid"#,
            &[&Uuid::parse_str(&c.flow_run_id).unwrap()],
        )
        .await
        .expect("select fallback run");
    let status: String = row.get(0);
    let result: Option<Value> = row.get(1);
    let err_text: String = row.get(2);
    assert_eq!(status, "SUCCEEDED");
    assert!(result.is_none(), "fallback must drop rejected result");
    assert!(err_text.contains("PersistError"), "expected PersistError in {err_text}");
}

#[tokio::test]
async fn svc_client_inflight_no_missed_wakeup_and_cleans_up_on_cancel() {
    let first_entered = Arc::new(Notify::new());
    let release_first = Arc::new(Notify::new());
    let req_count = Arc::new(AtomicUsize::new(0));
    let block_first = Arc::new(AtomicBool::new(true));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fe = Arc::clone(&first_entered);
    let rf = Arc::clone(&release_first);
    let rc = Arc::clone(&req_count);
    let bf = Arc::clone(&block_first);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let fe = Arc::clone(&fe);
            let rf = Arc::clone(&rf);
            let rc = Arc::clone(&rc);
            let bf = Arc::clone(&bf);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let n = rc.fetch_add(1, Ordering::SeqCst);
                if bf.load(Ordering::SeqCst) && n == 0 {
                    fe.notify_waiters();
                    rf.notified().await;
                    return;
                }
                let body = r#"{"vendor":"demo","authType":"API_KEY","creds":{"apiKey":"ok"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let client = SvcInternalClient::new(&format!("http://127.0.0.1:{port}"), "test-internal-token-32-chars-min!")
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    let resolver = Arc::new(ConnectorInstanceResolver::new(client, true));

    // Part 1: leader is cancelled mid-flight while waiter is suspended; waiter must wake,
    // retry, and succeed (inflight entry must NOT leak!).
    let r1 = Arc::clone(&resolver);
    let leader = tokio::spawn(async move {
        r1.resolve("conn-cancel", "run-1").await
    });
    first_entered.notified().await;

    let r2 = Arc::clone(&resolver);
    let waiter = tokio::spawn(async move {
        r2.resolve("conn-cancel", "run-1").await
    });
    tokio::time::sleep(Duration::from_millis(25)).await;
    block_first.store(false, Ordering::SeqCst);
    leader.abort();
    let _ = leader.await;
    release_first.notify_waiters();

    let w_res = tokio::time::timeout(Duration::from_secs(3), waiter)
        .await
        .expect("waiter must not hang when leader is cancelled")
        .expect("waiter join")
        .expect("waiter resolve ok");
    assert_eq!(w_res["creds"]["apiKey"], "ok");

    // Part 2: 100 concurrent bursts against fresh keys (no missed Notify wakeup).
    for i in 0..100 {
        let cid = format!("conn-race-{i}");
        let mut handles = Vec::new();
        for _ in 0..4 {
            let r = Arc::clone(&resolver);
            let c = cid.clone();
            handles.push(tokio::spawn(async move { r.resolve(&c, "run-2").await }));
        }
        for h in handles {
            let v = tokio::time::timeout(Duration::from_secs(2), h)
                .await
                .expect("concurrent resolve must not hang on missed notify")
                .unwrap()
                .unwrap();
            assert_eq!(v["creds"]["apiKey"], "ok");
        }
    }
    srv.abort();
}

#[tokio::test]
async fn handler_timeout_and_stop_bounded_by_abort_grace_ms() {
    // Hanging TCP server accepts and holds `/resolved-credentials` open forever (ignores cancel_rx).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _hold = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            sockets.push(s);
        }
    });

    let conn_id = "01a2cc6f-61a1-7008-a9e7-076f74d5f633";
    let snap = json!({
        "nodes": [{
            "id": "slow_slack",
            "componentId": "slack.slack_list_channels",
            "componentVersion": 1,
            "data": { "connectorInstanceId": conn_id }
        }],
        "edges": []
    });

    let svc = SvcInternalClient::new(
        &format!("http://127.0.0.1:{port}"),
        "test-internal-token-32-chars-min!",
    )
    .unwrap()
    .with_retry_delays_ms(vec![0]);

    // Case 1: timeout_seconds = 1 fires -> abort_grace_ms (120ms) aborts in-flight step -> TIMED_OUT.
    let src1 = Arc::new(InMemoryRunSource::new());
    let run_id1 = Uuid::new_v4().to_string();
    let n1 = Uuid::new_v4().to_string();
    src1.enqueue(
        FlowRunRecord {
            flow_run_id: run_id1.clone(),
            organization_id: Uuid::new_v4().to_string(),
            flow_id: Uuid::new_v4().to_string(),
            flow_name: Some("timeout-flow".into()),
            status: "QUEUED".into(),
            attempt: 1,
            max_retries: 0,
            auto_retry: false,
            inputs: json!({}),
            flow_snapshot: snap.clone(),
            timeout_seconds: Some(1),
            actor_user_id: None,
            session_id: None,
            principal_id: None,
            kind: None,
            target_vertex_id: None,
            seed_outputs: None,
            parent_flow_run_id: None,
            enqueue_nonce: n1.clone(),
            execution_target_agent_id: None,
            organization_is_active: Some(true),
            prepared_steps: None,
            prepared_graph: None,
            cancel_requested_at: None,
        },
        "USER",
    );
    let claimed1 = src1.claim("j31-worker:1", "USER", "default", &[]).await.unwrap().unwrap();
    let (_tx1, rx1) = watch::channel(None);
    let (mut deps1, sink1) = make_deps(src1.clone(), rx1);
    deps1.svc_client = Some(svc.clone());
    deps1.connector_resolver = Some(ConnectorInstanceResolver::new(svc.clone(), true));

    let t1 = Instant::now();
    let st1 = handle_claimed_run(&deps1, claimed1).await;
    let el1 = t1.elapsed();
    assert_eq!(st1, "TIMED_OUT");
    assert!(el1 < Duration::from_millis(2500), "timeout must be bounded by abort_grace_ms, took {el1:?}");
    let lines1 = sink1.lines().join("\n");
    assert!(
        lines1.contains("run_aborted_after_grace") && lines1.contains("\"inFlightUnsafe\":1"),
        "expected run_aborted_after_grace with inFlightUnsafe=1 in logs:\n{lines1}"
    );

    // Case 2: User Stop via Redis cancel channel -> abort_grace_ms (120ms) aborts -> CANCELLED.
    let src2 = Arc::new(InMemoryRunSource::new());
    let run_id2 = Uuid::new_v4().to_string();
    let n2 = Uuid::new_v4().to_string();
    src2.enqueue(
        FlowRunRecord {
            flow_run_id: run_id2.clone(),
            organization_id: Uuid::new_v4().to_string(),
            flow_id: Uuid::new_v4().to_string(),
            flow_name: Some("stop-flow".into()),
            status: "QUEUED".into(),
            attempt: 1,
            max_retries: 0,
            auto_retry: false,
            inputs: json!({}),
            flow_snapshot: snap,
            timeout_seconds: Some(30),
            actor_user_id: None,
            session_id: None,
            principal_id: None,
            kind: None,
            target_vertex_id: None,
            seed_outputs: None,
            parent_flow_run_id: None,
            enqueue_nonce: n2.clone(),
            execution_target_agent_id: None,
            organization_is_active: Some(true),
            prepared_steps: None,
            prepared_graph: None,
            cancel_requested_at: None,
        },
        "USER",
    );
    let claimed2 = src2.claim("j31-worker:1", "USER", "default", &[]).await.unwrap().unwrap();
    let (_tx2, rx2) = watch::channel(None);
    let (mut deps2, sink2) = make_deps(src2.clone(), rx2);
    deps2.svc_client = Some(svc.clone());
    deps2.connector_resolver = Some(ConnectorInstanceResolver::new(svc, true));

    let cancel_id = claimed2.flow_run_id.clone();
    let rurl = redis_url();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let client = redis::Client::open(rurl).unwrap();
        let mut conn = client.get_multiplexed_async_connection().await.unwrap();
        let key = format!("kf:j31:cancel:{cancel_id}");
        let chan = format!("run:{cancel_id}:cancel");
        let _: () = redis::cmd("SET").arg(&key).arg("1").query_async(&mut conn).await.unwrap();
        let _: () = redis::cmd("PUBLISH").arg(&chan).arg("1").query_async(&mut conn).await.unwrap();
    });

    let t2 = Instant::now();
    let st2 = handle_claimed_run(&deps2, claimed2).await;
    let el2 = t2.elapsed();
    assert_eq!(st2, "CANCELLED");
    assert!(el2 < Duration::from_millis(2500), "stop must be bounded by abort_grace_ms, took {el2:?}");
    let lines2 = sink2.lines().join("\n");
    assert!(
        lines2.contains("run_aborted_after_grace") && lines2.contains("\"inFlightUnsafe\":1"),
        "expected run_aborted_after_grace with inFlightUnsafe=1 on Stop:\n{lines2}"
    );
}

struct FlakyLoadSource {
    inner: InMemoryRunSource,
    load_calls: AtomicUsize,
    heartbeat_calls: AtomicUsize,
    give_back_calls: AtomicUsize,
    finish_calls: AtomicUsize,
    transient_failures: usize,
    non_transient_failures: usize,
}

#[async_trait]
impl RunSource for FlakyLoadSource {
    async fn register_worker(&self, w: &str, c: &[String], s: &[String], r: Option<&str>, h: Option<&str>) -> Result<(), RunSourceError> {
        self.inner.register_worker(w, c, s, r, h).await
    }
    async fn beat_worker(&self, w: &str) -> Result<bool, RunSourceError> {
        self.inner.beat_worker(w).await
    }
    async fn claim_next_run(&self, w: &str, t: &str, c: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> {
        self.inner.claim_next_run(w, t, c, n).await
    }
    async fn claimed_run(&self, w: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> {
        self.inner.claimed_run(w, n).await
    }
    async fn load_run(&self, id: &str, nonce: &str) -> Result<Option<FlowRunRecord>, RunSourceError> {
        let idx = self.load_calls.fetch_add(1, Ordering::SeqCst);
        if idx < self.transient_failures {
            return Err(RunSourceError::TransientAway("pg temporarily down".into()));
        }
        if idx < self.non_transient_failures {
            return Err(RunSourceError::Other("permission denied".into()));
        }
        self.inner.load_run(id, nonce).await
    }
    async fn get_secret_refs(&self, id: &str, nonce: &str, refs: &[String]) -> Result<Vec<SecretRefRecord>, RunSourceError> {
        self.inner.get_secret_refs(id, nonce, refs).await
    }
    async fn get_platform_setting(&self, k: &str) -> Result<Option<String>, RunSourceError> {
        self.inner.get_platform_setting(k).await
    }
    async fn times_lost(&self, id: &str, nonce: &str) -> Result<u32, RunSourceError> {
        self.inner.times_lost(id, nonce).await
    }
    async fn record_first_write(&self, id: &str, nonce: &str, h: bool) -> Result<bool, RunSourceError> {
        self.inner.record_first_write(id, nonce, h).await
    }
    async fn record_stop(&self, a: &[(String, String)]) -> Result<u64, RunSourceError> {
        self.inner.record_stop(a).await
    }
    async fn heartbeat(&self, id: &str, nonce: &str) -> Result<bool, RunSourceError> {
        self.heartbeat_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.heartbeat(id, nonce).await
    }
    async fn persist_vertex_config_hashes(&self, id: &str, n: &str, h: &BTreeMap<String, String>) -> Result<bool, RunSourceError> {
        self.inner.persist_vertex_config_hashes(id, n, h).await
    }
    async fn finish_run(&self, o: TerminalOutcome) -> Result<Option<FinishRunResult>, RunSourceError> {
        self.finish_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.finish_run(o).await
    }
    async fn reset_for_retry(&self, id: &str, n: &str, s: Option<Value>, r: u64, k: u64) -> Result<Option<u32>, RunSourceError> {
        self.inner.reset_for_retry(id, n, s, r, k).await
    }
    async fn give_back_run(&self, id: &str, n: &str, a: bool) -> Result<bool, RunSourceError> {
        self.give_back_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.give_back_run(id, n, a).await
    }
}

fn empty_run(id: &str, nonce: &str) -> FlowRunRecord {
    FlowRunRecord {
        flow_run_id: id.to_string(),
        organization_id: Uuid::new_v4().to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("load-retry-flow".into()),
        status: "QUEUED".into(),
        attempt: 1,
        max_retries: 0,
        auto_retry: false,
        inputs: json!({}),
        flow_snapshot: json!({
            "nodes": [{
                "id": "v1",
                "type": "component",
                "componentId": "generic.webhook_trigger",
                "componentVersion": 1,
                "data": {}
            }],
            "edges": []
        }),
        timeout_seconds: Some(15),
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
    }
}

#[tokio::test]
async fn handler_load_run_retries_transient_with_heartbeat_and_gives_back_on_cutoff() {
    // Case 1: 2 transient load_run failures -> retries with heartbeat running -> SUCCEEDED.
    let inner = InMemoryRunSource::new();
    let id1 = Uuid::new_v4().to_string();
    let n1 = Uuid::new_v4().to_string();
    inner.enqueue(empty_run(&id1, &n1), "USER");
    let c1 = inner.claim("j31-worker:1", "USER", "default", &[]).await.unwrap().unwrap();
    let src1 = Arc::new(FlakyLoadSource {
        inner,
        load_calls: AtomicUsize::new(0),
        heartbeat_calls: AtomicUsize::new(0),
        give_back_calls: AtomicUsize::new(0),
        finish_calls: AtomicUsize::new(0),
        transient_failures: 2,
        non_transient_failures: 0,
    });
    let (_tx1, rx1) = watch::channel(None);
    let (deps1, _) = make_deps(src1.clone(), rx1);
    let st1 = handle_claimed_run(&deps1, c1).await;
    assert_eq!(st1, "SUCCEEDED");
    assert_eq!(src1.load_calls.load(Ordering::SeqCst), 3);
    assert!(src1.heartbeat_calls.load(Ordering::SeqCst) >= 1, "heartbeat must run during load_run retries");

    // Case 2: 3 non-transient failures -> marks terminal FAILED (never silently dropped).
    let inner2 = InMemoryRunSource::new();
    let id2 = Uuid::new_v4().to_string();
    let n2 = Uuid::new_v4().to_string();
    inner2.enqueue(empty_run(&id2, &n2), "USER");
    let c2 = inner2.claim("j31-worker:1", "USER", "default", &[]).await.unwrap().unwrap();
    let src2 = Arc::new(FlakyLoadSource {
        inner: inner2,
        load_calls: AtomicUsize::new(0),
        heartbeat_calls: AtomicUsize::new(0),
        give_back_calls: AtomicUsize::new(0),
        finish_calls: AtomicUsize::new(0),
        transient_failures: 0,
        non_transient_failures: 10,
    });
    let (_tx2, rx2) = watch::channel(None);
    let (deps2, _) = make_deps(src2.clone(), rx2);
    let st2 = handle_claimed_run(&deps2, c2).await;
    assert_eq!(st2, "FAILED");
    assert_eq!(src2.load_calls.load(Ordering::SeqCst), 3);
    assert_eq!(src2.finish_calls.load(Ordering::SeqCst), 1);

    // Case 3: cut_off during transient load outage -> calls give_back_run(false).
    let inner3 = InMemoryRunSource::new();
    let id3 = Uuid::new_v4().to_string();
    let n3 = Uuid::new_v4().to_string();
    inner3.enqueue(empty_run(&id3, &n3), "USER");
    let c3 = inner3.claim("j31-worker:1", "USER", "default", &[]).await.unwrap().unwrap();
    let src3 = Arc::new(FlakyLoadSource {
        inner: inner3,
        load_calls: AtomicUsize::new(0),
        heartbeat_calls: AtomicUsize::new(0),
        give_back_calls: AtomicUsize::new(0),
        finish_calls: AtomicUsize::new(0),
        transient_failures: 100,
        non_transient_failures: 0,
    });
    let (tx3, rx3) = watch::channel(None);
    let (deps3, _) = make_deps(src3.clone(), rx3);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = tx3.send(Some(WorkerEnd::Stopped));
    });
    let st3 = handle_claimed_run(&deps3, c3).await;
    assert_eq!(st3, "GIVEN_BACK");
    assert_eq!(src3.give_back_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn pg_load_run_recovers_after_dropped_connection() {
    let admin = connect_admin().await;
    let pg = Arc::new(PostgresRunSource::new(pg_worker_url()).expect("PostgresRunSource"));
    let worker_id = format!("j31-drop-{}", Uuid::new_v4());
    let claimed = seed_running_run(
        &admin,
        &pg,
        &worker_id,
        json!({
            "nodes": [{
                "id": "v1",
                "type": "component",
                "componentId": "generic.webhook_trigger",
                "componentVersion": 1,
                "data": {}
            }],
            "edges": []
        }),
    )
    .await;

    // Terminate all idle backends for kf_worker_user right before handle_claimed_run calls load_run.
    let killed: i64 = admin
        .query_one(
            "SELECT count(*)::bigint FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'kf_worker_user' AND pid <> pg_backend_pid()) s",
            &[],
        )
        .await
        .expect("terminate worker backends")
        .get(0);
    assert!(killed >= 1, "expected at least 1 idle worker backend to terminate");

    let (_tx, rx) = watch::channel(None);
    let (deps, _) = make_deps(pg.clone(), rx);
    let st = handle_claimed_run(&deps, claimed).await;
    assert_eq!(st, "SUCCEEDED");
}
