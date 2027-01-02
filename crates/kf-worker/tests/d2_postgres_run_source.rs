use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kf_worker::config::WorkerConfig;
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::pg_run_source::PostgresRunSource;
use kf_worker::run_source::{RunSource, RunSourceError, TerminalErrorBody, TerminalOutcome};
use kf_worker::runtime::WorkerRuntime;
use serde_json::{json, Value};
use tokio_postgres::NoTls;
use uuid::Uuid;

fn pg_admin_url() -> String {
    std::env::var("KF_TEST_PG_ADMIN_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "postgres://kf_admin:kf_admin_pw@127.0.0.1:15432/kf_d2_test?sslmode=disable".to_string())
}

fn pg_worker_url() -> String {
    std::env::var("KF_TEST_PG_WORKER_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "postgres://kf_worker_user:kf_worker_pw@127.0.0.1:15432/kf_d2_test?sslmode=disable".to_string())
}

fn redis_url() -> String {
    std::env::var("KF_TEST_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "redis://127.0.0.1:16399".to_string())
}

async fn connect_admin() -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(&pg_admin_url(), NoTls)
        .await
        .expect("connect admin postgres (kf-ext-pg)");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

async fn connect_worker_raw() -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(&pg_worker_url(), NoTls)
        .await
        .expect("connect worker postgres (kf_worker_user)");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

async fn reset_tables(admin: &tokio_postgres::Client) {
    admin
        .batch_execute("TRUNCATE flow_runs, flows, organizations, runner_v1.workers, runner_v1.step_sets CASCADE")
        .await
        .expect("truncate test tables");
}

async fn new_org(admin: &tokio_postgres::Client, limit: i32, active: bool) -> Uuid {
    let row = admin
        .query_one(
            r#"INSERT INTO organizations (name, slug, "runsMaxConcurrent", "isActive")
               VALUES ('d2-org', gen_random_uuid()::text, $1, $2)
               RETURNING "organizationId""#,
            &[&limit, &active],
        )
        .await
        .expect("insert org");
    row.get(0)
}

async fn new_flow(admin: &tokio_postgres::Client, org_id: Uuid) -> Uuid {
    let row = admin
        .query_one(
            r#"INSERT INTO flows ("organizationId", name) VALUES ($1, 'd2-flow') RETURNING "flowId""#,
            &[&org_id],
        )
        .await
        .expect("insert flow");
    row.get(0)
}

async fn new_run(
    admin: &tokio_postgres::Client,
    flow_id: Uuid,
    tier: &str,
    steps: Option<&[&str]>,
    snapshot: Value,
    inputs: Value,
) -> Uuid {
    let steps_vec: Option<Vec<String>> = steps.map(|s| s.iter().map(|x| x.to_string()).collect());
    let row = admin
        .query_one(
            r#"INSERT INTO flow_runs (
                 "organizationId", "flowId", status, "triggeredBy", "priorityTier",
                 "flowSnapshot", inputs, "enqueueNonce", "stepSetId", attempt, "enqueuedAt"
               )
               SELECT "organizationId", "flowId", 'QUEUED', 'API', $2::text::public.run_priority_tier_enum,
                      $3::jsonb, $4::jsonb, gen_random_uuid(),
                      CASE WHEN $5::text[] IS NOT NULL THEN runner_v1.step_set($5::text[]) END,
                      1, now()
                 FROM flows WHERE "flowId" = $1
               RETURNING "flowRunId""#,
            &[&flow_id, &tier, &snapshot, &inputs, &steps_vec],
        )
        .await
        .expect("insert queued run");
    row.get(0)
}

#[tokio::test]
async fn d2_postgres_least_privilege_lifecycle_and_step_set() {
    let admin = connect_admin().await;
    reset_tables(&admin).await;

    // 1. Worker DB user (`kf_worker_user` in role `kf_runner`) cannot read any table directly.
    let raw_worker = connect_worker_raw().await;
    let err1 = raw_worker
        .query("SELECT 1 FROM public.flow_runs", &[])
        .await
        .expect_err("kf_worker_user must NOT read public.flow_runs");
    let db1 = err1.as_db_error().expect("expected db error");
    assert_eq!(db1.code().code(), "42501", "expected insufficient_privilege, got {db1:?}");
    let err2 = raw_worker
        .query("SELECT 1 FROM runner_v1.workers", &[])
        .await
        .expect_err("kf_worker_user must NOT read runner_v1.workers");
    let db2 = err2.as_db_error().expect("expected db error");
    assert_eq!(db2.code().code(), "42501", "expected insufficient_privilege, got {db2:?}");

    let pg = PostgresRunSource::new(pg_worker_url()).expect("create PostgresRunSource");
    let worker_id = format!("d2-worker-{}", Uuid::new_v4());
    let steps = kf_engine::engine::supported_step_specs();
    assert_eq!(
        steps.len(),
        kf_engine::engine::live_worker_component_versions().len(),
        "supported_step_specs must match live_worker_component_versions"
    );
    assert!(steps.len() >= 33);
    let tiers = vec!["HIGH".to_string(), "DEFAULT".to_string(), "LOW".to_string()];

    // 2. Claim before register_worker returns KF002 -> NotRegistered.
    let pre_nonce = Uuid::new_v4().to_string();
    let pre_err = pg
        .claim_next_run(&worker_id, "0.1.0", &worker_id, &pre_nonce)
        .await
        .expect_err("unregistered worker must get KF002");
    assert!(
        matches!(pre_err, RunSourceError::NotRegistered(_)),
        "expected NotRegistered, got {pre_err:?}"
    );

    // Register with exact live step list & verify beat_worker.
    pg.register_worker(&worker_id, &tiers, &steps, Some("0.1.0"), Some(&worker_id))
        .await
        .expect("register_worker");
    assert!(pg.beat_worker(&worker_id).await.expect("beat_worker"));

    // Deleting worker row (as admin) causes beat_worker=false and claim=NotRegistered; re-register recovers.
    admin
        .execute(r#"DELETE FROM runner_v1.workers WHERE "workerId" = $1"#, &[&worker_id])
        .await
        .unwrap();
    assert!(!pg.beat_worker(&worker_id).await.unwrap());
    assert!(matches!(
        pg.claim_next_run(&worker_id, "0.1.0", &worker_id, &pre_nonce).await,
        Err(RunSourceError::NotRegistered(_))
    ));
    pg.register_worker(&worker_id, &tiers, &steps, Some("0.1.0"), Some(&worker_id))
        .await
        .expect("re-register worker");

    // 3. Step-set filtering: only Run A (known steps & versions) is claimed.
    let org_id = new_org(&admin, 5, true).await;
    let other_org_id = new_org(&admin, 5, true).await;
    let flow_id = new_flow(&admin, org_id).await;

    let run_unknown = new_run(
        &admin,
        flow_id,
        "HIGH",
        Some(&["generic.webhook_trigger@1", "kineticflux.llm@3"]),
        json!({ "nodes": [] }),
        json!({}),
    )
    .await;
    let run_wrong_ver = new_run(
        &admin,
        flow_id,
        "HIGH",
        Some(&["kineticflux.http_request@99"]),
        json!({ "nodes": [] }),
        json!({}),
    )
    .await;
    let run_a = new_run(
        &admin,
        flow_id,
        "DEFAULT",
        Some(&["generic.webhook_trigger@1", "core.data-mapper@6"]),
        json!({ "nodes": [{ "id": "t1", "componentId": "generic.webhook_trigger", "componentVersion": 1, "data": {} }] }),
        json!({ "t1": { "body": { "hello": "world" } } }),
    )
    .await;

    let nonce_a = Uuid::new_v4().to_string();
    let claimed_a = pg
        .claim_next_run(&worker_id, "0.1.0", &worker_id, &nonce_a)
        .await
        .expect("claim run_a")
        .expect("expected run_a");
    assert_eq!(claimed_a.flow_run_id, run_a.to_string());
    assert_eq!(claimed_a.enqueue_nonce, nonce_a);
    assert_eq!(claimed_a.tier, "DEFAULT");
    assert_eq!(claimed_a.attempt, 1);

    // No other startable runs (HIGH unknown-step and wrong-version stay QUEUED).
    assert!(pg
        .claim_next_run(&worker_id, "0.1.0", &worker_id, &Uuid::new_v4().to_string())
        .await
        .unwrap()
        .is_none());
    for untouched in [run_unknown, run_wrong_ver] {
        let st: String = admin
            .query_one(r#"SELECT status::text FROM flow_runs WHERE "flowRunId" = $1"#, &[&untouched])
            .await
            .unwrap()
            .get(0);
        assert_eq!(st, "QUEUED");
    }

    // 4. Lost-answer recovery (`claimed_run`).
    let recovered = pg
        .claimed_run(&worker_id, &nonce_a)
        .await
        .unwrap()
        .expect("claimed_run must recover nonce_a");
    assert_eq!(recovered.flow_run_id, run_a.to_string());
    assert_eq!(recovered.enqueue_nonce, nonce_a);
    assert!(pg
        .claimed_run(&worker_id, &Uuid::new_v4().to_string())
        .await
        .unwrap()
        .is_none());

    // 5. Full lifecycle: load_run, get_secret_refs, get_platform_setting, heartbeat, hashes, first_write, finish.
    let loaded = pg
        .load_run(&run_a.to_string(), &nonce_a)
        .await
        .unwrap()
        .expect("load_run");
    assert_eq!(loaded.flow_run_id, run_a.to_string());
    assert_eq!(loaded.organization_is_active, Some(true));
    assert_eq!(loaded.inputs["t1"]["body"]["hello"], "world");
    assert!(pg
        .load_run(&run_a.to_string(), &Uuid::new_v4().to_string())
        .await
        .unwrap()
        .is_none());

    let own_secret: Uuid = admin
        .query_one(
            r#"INSERT INTO secret_refs ("organizationId", name, kind, "vaultPath")
               VALUES ($1, 'own', enum_first(NULL::secret_kind_enum), 'org/own')
               RETURNING "secretRefId""#,
            &[&org_id],
        )
        .await
        .unwrap()
        .get(0);
    let other_secret: Uuid = admin
        .query_one(
            r#"INSERT INTO secret_refs ("organizationId", name, kind, "vaultPath")
               VALUES ($1, 'other', enum_first(NULL::secret_kind_enum), 'other/sec')
               RETURNING "secretRefId""#,
            &[&other_org_id],
        )
        .await
        .unwrap()
        .get(0);
    let refs = pg
        .get_secret_refs(
            &run_a.to_string(),
            &nonce_a,
            &[own_secret.to_string(), other_secret.to_string()],
        )
        .await
        .unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].vault_path, "org/own");

    admin
        .execute(
            r#"INSERT INTO platform_settings (key, value) VALUES ('schema_validate_timeout_ms', '5000')
               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"#,
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        pg.get_platform_setting("schema_validate_timeout_ms").await.unwrap(),
        Some("5000".to_string())
    );
    assert_eq!(
        pg.get_platform_setting("not_allowed_key").await.unwrap(),
        None
    );

    assert!(pg.heartbeat(&run_a.to_string(), &nonce_a).await.unwrap());
    assert!(!pg.heartbeat(&run_a.to_string(), &Uuid::new_v4().to_string()).await.unwrap());

    let mut hashes = BTreeMap::new();
    hashes.insert("t1".to_string(), "hash-abc".to_string());
    assert!(pg
        .persist_vertex_config_hashes(&run_a.to_string(), &nonce_a, &hashes)
        .await
        .unwrap());
    let db_hashes: Value = admin
        .query_one(r#"SELECT "vertexConfigHashes" FROM flow_runs WHERE "flowRunId" = $1"#, &[&run_a])
        .await
        .unwrap()
        .get(0);
    assert_eq!(db_hashes["t1"], "hash-abc");

    // Harmless first write keeps unwrittenNonce; non-harmless clears it and sets wroteNonce.
    assert!(pg.record_first_write(&run_a.to_string(), &nonce_a, true).await.unwrap());
    let uw1: Option<String> = admin
        .query_one(r#"SELECT "unwrittenNonce" FROM flow_runs WHERE "flowRunId" = $1"#, &[&run_a])
        .await
        .unwrap()
        .get(0);
    assert_eq!(uw1.as_deref(), Some(nonce_a.as_str()));

    assert!(pg.record_first_write(&run_a.to_string(), &nonce_a, false).await.unwrap());
    let row_fw = admin
        .query_one(r#"SELECT "unwrittenNonce", "wroteNonce" FROM flow_runs WHERE "flowRunId" = $1"#, &[&run_a])
        .await
        .unwrap();
    assert!(row_fw.get::<_, Option<String>>(0).is_none());
    assert_eq!(row_fw.get::<_, Option<String>>(1).as_deref(), Some(nonce_a.as_str()));

    // Once written (harmless=false), give_back_run MUST refuse.
    assert!(!pg.give_back_run(&run_a.to_string(), &nonce_a, false).await.unwrap());

    // finish_run succeeds once, returns FinishRunResult, and second finish_run returns None.
    let outcome = TerminalOutcome {
        flow_run_id: run_a.to_string(),
        enqueue_nonce: nonce_a.clone(),
        status: "SUCCEEDED".to_string(),
        finished_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        result: Some(json!({ "ok": true })),
        error: None,
        kept_compute_ms: 42,
        ended_ms_ago: 150,
    };
    let fin = pg
        .finish_run(outcome.clone())
        .await
        .unwrap()
        .expect("finish_run must return result");
    assert_eq!(fin.organization_id, org_id.to_string());
    assert_eq!(fin.flow_id, flow_id.to_string());
    assert!(pg.finish_run(outcome).await.unwrap().is_none());

    // 6. Unwritten run: times_lost, record_stop, give_back_run (rotates nonce without returning it), reset_for_retry.
    let run_b = new_run(
        &admin,
        flow_id,
        "DEFAULT",
        Some(&["generic.manual_trigger@1"]),
        json!({ "nodes": [] }),
        json!({}),
    )
    .await;
    let nonce_b1 = Uuid::new_v4().to_string();
    let cb1 = pg
        .claim_next_run(&worker_id, "0.1.0", &worker_id, &nonce_b1)
        .await
        .unwrap()
        .expect("claim run_b");
    assert_eq!(cb1.flow_run_id, run_b.to_string());
    assert_eq!(pg.times_lost(&run_b.to_string(), &nonce_b1).await.unwrap(), 0);
    assert_eq!(pg.record_stop(&[(run_b.to_string(), nonce_b1.clone())]).await.unwrap(), 1);
    assert!(pg.give_back_run(&run_b.to_string(), &nonce_b1, false).await.unwrap());
    // Old nonce is now invalid.
    assert!(!pg.heartbeat(&run_b.to_string(), &nonce_b1).await.unwrap());

    // Re-claim run_b and test reset_for_retry (returns attempt=2, no nonce).
    let nonce_b2 = Uuid::new_v4().to_string();
    let cb2 = pg
        .claim_next_run(&worker_id, "0.1.0", &worker_id, &nonce_b2)
        .await
        .unwrap()
        .expect("re-claim run_b");
    assert_eq!(cb2.flow_run_id, run_b.to_string());
    tokio::time::sleep(Duration::from_millis(15)).await;
    let next_attempt = pg
        .reset_for_retry(
            &run_b.to_string(),
            &nonce_b2,
            Some(json!({ "t1": { "done": true } })),
            50,
            123,
        )
        .await
        .unwrap();
    assert_eq!(next_attempt, Some(2));
    let db_b = admin
        .query_one(
            r#"SELECT status::text, attempt, "keptComputeMs"::bigint, "computeAttempts", "seedOutputs" FROM flow_runs WHERE "flowRunId" = $1"#,
            &[&run_b],
        )
        .await
        .unwrap();
    assert_eq!(db_b.get::<_, String>(0), "QUEUED");
    assert_eq!(db_b.get::<_, i32>(1), 2);
    // AddFlowRunsComputeAttempts trigger moves keptComputeMs into computeAttempts[last].kept = LEAST(kept, ms) and clears the column.
    assert!(db_b.get::<_, Option<i64>>(2).is_none());
    let attempts = db_b.get::<_, Value>(3);
    let last_attempt = attempts.as_array().and_then(|a| a.last()).expect("computeAttempts entry");
    let ms = last_attempt["ms"].as_i64().expect("attempt ms");
    let kept = last_attempt["kept"].as_i64().expect("attempt kept");
    assert_eq!(kept, ms.min(123));
    assert!(kept > 0 && kept <= 123);
    assert!(last_attempt.get("lost").is_none());
    assert_eq!(db_b.get::<_, Value>(4)["t1"]["done"], true);

    tokio::time::sleep(Duration::from_millis(80)).await;
    let nonce_b3 = Uuid::new_v4().to_string();
    let cb3 = pg
        .claim_next_run(&worker_id, "0.1.0", &worker_id, &nonce_b3)
        .await
        .unwrap()
        .expect("claim attempt 2 after retryAvailableAt");
    assert_eq!(cb3.attempt, 2);

    // Finish cleanly so table state is tidy.
    let fin_b = pg
        .finish_run(TerminalOutcome {
            flow_run_id: run_b.to_string(),
            enqueue_nonce: nonce_b3,
            status: "FAILED".to_string(),
            finished_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            result: None,
            error: Some(TerminalErrorBody::simple("TestError", "done")),
            kept_compute_ms: 0,
            ended_ms_ago: 0,
        })
        .await
        .unwrap();
    assert!(fin_b.is_some());
}

/// Calls that follow each other stay on one connection, which then knows the plans of our functions.
#[tokio::test]
async fn calls_in_a_row_use_one_connection_and_calls_at_once_use_more() {
    let admin = connect_admin().await;
    let connections = || async {
        let row = admin
            .query_one("SELECT count(*) FROM pg_stat_activity WHERE application_name = 'kf-slot-test'", &[])
            .await
            .expect("count connections");
        row.get::<_, i64>(0)
    };
    let source = PostgresRunSource::new(format!("{}&application_name=kf-slot-test", pg_worker_url())).expect("run source");
    let call = || source.heartbeat("01950000-0000-7000-8000-000000000001", "01950000-0000-7000-8000-000000000002");
    for _ in 0..20 {
        assert!(!call().await.expect("heartbeat of an unknown run"));
    }
    assert_eq!(connections().await, 1);

    // A call that is dropped half way gives its place back.
    for _ in 0..50 {
        let _ = tokio::time::timeout(Duration::from_micros(50), call()).await;
    }
    for _ in 0..20 {
        call().await.expect("heartbeat");
    }
    assert_eq!(connections().await, 1);

    let answers = tokio::join!(call(), call(), call());
    assert!(answers.0.is_ok() && answers.1.is_ok() && answers.2.is_ok());
    assert_eq!(connections().await, 3);

    // More calls than connections: all are answered.
    let many = (0..200).map(|_| {
        let source = source.clone();
        tokio::spawn(async move { source.heartbeat("01950000-0000-7000-8000-000000000001", "01950000-0000-7000-8000-000000000002").await })
    });
    for answer in many.collect::<Vec<_>>() {
        assert!(!answer.await.expect("task").expect("heartbeat"));
    }
}

#[tokio::test]
async fn d2_worker_runtime_claims_and_runs_from_postgres() {
    let admin = connect_admin().await;
    reset_tables(&admin).await;

    let org_id = new_org(&admin, 5, true).await;
    let flow_id = new_flow(&admin, org_id).await;
    let snapshot = json!({
        "nodes": [
            {
                "id": "trig",
                "type": "component",
                "componentId": "generic.webhook_trigger",
                "componentVersion": 1,
                "data": { "endpoint": "{{backendUrl}}/webhooks/{{flowId}}/{{triggerId}}" }
            },
            {
                "id": "map1",
                "type": "component",
                "componentId": "core.data-mapper",
                "componentVersion": 6,
                "data": {
                    "config": {
                        "mappings": [{ "sourcePath": "$.user.name", "targetPath": "$.customerName" }]
                    }
                }
            }
        ],
        "edges": [
            { "source": "trig", "sourceHandle": "body", "target": "map1", "targetHandle": "source" }
        ]
    });
    let inputs = json!({
        "trig": {
            "body": { "user": { "name": "Elena" } },
            "headers": { "X-Api-Key": "drop-me", "Content-Type": "application/json" },
            "query": {}
        }
    });
    let run_id = new_run(
        &admin,
        flow_id,
        "DEFAULT",
        Some(&["generic.webhook_trigger@1", "core.data-mapper@6"]),
        snapshot,
        inputs,
    )
    .await;

    let pg = Arc::new(PostgresRunSource::new(pg_worker_url()).expect("PostgresRunSource"));
    let rurl = redis_url();
    let fb_dir = std::env::temp_dir().join(format!("kf-d2-fb-{}", Uuid::new_v4()));
    let term_dir = fb_dir.join("term");
    let art_dir = fb_dir.join("art");
    let _ = std::fs::create_dir_all(&term_dir);
    let _ = std::fs::create_dir_all(&art_dir);
    let mut cfg = WorkerConfig::from_lookup(|k| match k {
        "REDIS_URL" => Some(rurl.clone()),
        "WORKER_POLL_INTERVAL_MS" => Some("20".to_string()),
        "TERMINAL_FALLBACK_DIR" => Some(term_dir.display().to_string()),
        "ARTIFACT_FALLBACK_DIR" => Some(art_dir.display().to_string()),
        _ => None,
    })
    .unwrap();
    cfg.health_port = None;
    let log = WorkerLogger::with_sink("d2-rt".into(), Arc::new(MemoryLogSink::new()));
    let mut rt = WorkerRuntime::start(cfg, pg, log).await.expect("start WorkerRuntime on Postgres");

    let mut final_row = None;
    for _ in 0..100 {
        let row = admin
            .query_one(
                r#"SELECT status::text, result, "vertexConfigHashes" FROM flow_runs WHERE "flowRunId" = $1"#,
                &[&run_id],
            )
            .await
            .unwrap();
        let st: String = row.get(0);
        if st == "SUCCEEDED" || st == "FAILED" {
            final_row = Some((st, row.get::<_, Option<Value>>(1), row.get::<_, Option<Value>>(2)));
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = std::fs::remove_dir_all(&fb_dir);

    assert!(rt.shutdown().await);
    let (status, result, hashes) = final_row.expect("run did not finish in time");
    assert_eq!(status, "SUCCEEDED");
    let res = result.expect("result JSON");
    assert_eq!(res["outputs"]["map1"]["result"]["customerName"], "Elena");
    assert!(res["outputs"]["trig"]["headers"].get("X-Api-Key").is_none());
    let h = hashes.expect("vertexConfigHashes");
    assert!(h.get("trig").is_some());
    assert!(h.get("map1").is_some());
}

fn delay_60s_snapshot() -> Value {
    json!({
        "nodes": [
            {
                "id": "trig",
                "type": "component",
                "componentId": "generic.webhook_trigger",
                "componentVersion": 1,
                "data": { "endpoint": "{{backendUrl}}/webhooks/{{flowId}}/{{triggerId}}" }
            },
            {
                "id": "d1",
                "type": "component",
                "componentId": "core.delay",
                "componentVersion": 4,
                "data": { "mode": "duration", "durationMs": 60000 }
            }
        ],
        "edges": [
            { "source": "trig", "sourceHandle": "body", "target": "d1", "targetHandle": "passthrough" }
        ]
    })
}

async fn wait_run_running(admin: &tokio_postgres::Client, run_id: Uuid) {
    for _ in 0..300 {
        let row = admin
            .query_one(
                r#"SELECT status::text FROM flow_runs WHERE "flowRunId" = $1"#,
                &[&run_id],
            )
            .await
            .expect("poll flow_runs status");
        let st: String = row.get(0);
        if st == "RUNNING" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("run {run_id} did not enter RUNNING state within 15s");
}

async fn wait_worker_ready_port(port: u16) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for _ in 0..300 {
        if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            let _ = s
                .write_all(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await;
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf).await {
                if std::str::from_utf8(&buf[..n]).is_ok_and(|t| t.contains("200 OK")) {
                    return;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("kf-worker did not become ready on port {port}");
}

async fn free_port() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

/// Job 9d-b: closing the PTY master delivers SIGHUP AND makes stdout return EIO
/// while `is_terminal()` is still true. `kf-worker` must NOT panic, must record
/// `stoppedNonce`, and must exit 0.
#[tokio::test]
async fn d2_real_worker_pty_closed_sighup_records_stop_and_exits_zero() {
    let admin = connect_admin().await;
    reset_tables(&admin).await;

    let org_id = new_org(&admin, 5, true).await;
    let flow_id = new_flow(&admin, org_id).await;
    let run_id = new_run(
        &admin,
        flow_id,
        "DEFAULT",
        Some(&["generic.webhook_trigger@1", "core.delay@4"]),
        delay_60s_snapshot(),
        json!({ "trig": { "body": {}, "headers": {}, "query": {} } }),
    )
    .await;

    let port = free_port().await;
    let fb_dir = std::env::temp_dir().join(format!("kf-d2-pty-hup-{}", Uuid::new_v4()));
    let term_dir = fb_dir.join("term");
    let art_dir = fb_dir.join("art");
    let _ = std::fs::create_dir_all(&term_dir);
    let _ = std::fs::create_dir_all(&art_dir);
    let bin = env!("CARGO_BIN_EXE_kf-worker");
    let db_url = pg_worker_url();
    let rurl = redis_url();

    let py_script = r#"
import fcntl, json, os, pty, select, subprocess, sys, termios, time
bin_path, port, db_url, redis_url, term_dir, art_dir, ctrl_file = sys.argv[1:]
master, slave = pty.openpty()
def setup():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
env = dict(os.environ)
env.update({
    "DATABASE_URL": db_url,
    "REDIS_URL": redis_url,
    "WORKER_POLL_INTERVAL_MS": "20",
    "WORKER_SHUTDOWN_DRAIN_TIMEOUT_S": "5",
    "WORKER_HEALTH_PORT": port,
    "WORKER_STABLE_ID": "kf-pty-hup-test",
    "TERMINAL_FALLBACK_DIR": term_dir,
    "ARTIFACT_FALLBACK_DIR": art_dir,
    "SVC_INTERNAL_URL": "http://127.0.0.1:1",
    "SVC_INTERNAL_TOKEN": "test-token",
    "NODE_ENV": "test",
})
p = subprocess.Popen([bin_path], stdin=slave, stdout=slave, stderr=slave, env=env, preexec_fn=setup, close_fds=True)
os.close(slave)
deadline = time.time() + 30
while not os.path.exists(ctrl_file) and time.time() < deadline:
    if p.poll() is not None:
        print(json.dumps({"error": "exited_early", "rc": p.returncode}))
        sys.exit(2)
    r, _, _ = select.select([master], [], [], 0.05)
    if r:
        try: os.read(master, 4096)
        except OSError: pass
if not os.path.exists(ctrl_file):
    p.kill()
    print(json.dumps({"error": "timeout_waiting_for_close_signal"}))
    sys.exit(3)
t0 = time.time()
os.close(master)  # Real terminal window close: kernel SIGHUP + EIO on stdout!
rc = p.wait(timeout=20)
elapsed_ms = int((time.time() - t0) * 1000)
print(json.dumps({"rc": rc, "elapsedMs": elapsed_ms}))
"#;

    let ctrl_file = fb_dir.join("close-now");
    let py = tokio::process::Command::new("python3")
        .args([
            "-c",
            py_script,
            bin,
            &port.to_string(),
            &db_url,
            &rurl,
            &term_dir.display().to_string(),
            &art_dir.display().to_string(),
            &ctrl_file.display().to_string(),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn python3 PTY harness");

    wait_worker_ready_port(port).await;
    wait_run_running(&admin, run_id).await;

    // Trigger PTY master close.
    std::fs::write(&ctrl_file, b"go").unwrap();

    // Wait for exit report and verify stoppedNonce in Postgres.
    let out = py.wait_with_output().await.expect("wait python3 PTY harness");
    let _ = std::fs::remove_dir_all(&fb_dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "python PTY harness failed: stdout={stdout} stderr={stderr}");
    let report: Value = serde_json::from_str(stdout.trim()).expect("parse PTY JSON report");
    assert_eq!(report["rc"], 0, "expected kf-worker exit 0 after PTY close/SIGHUP, got {report}");

    let row = admin
        .query_one(
            r#"SELECT "stoppedNonce" FROM flow_runs WHERE "flowRunId" = $1"#,
            &[&run_id],
        )
        .await
        .expect("query stoppedNonce");
    let stopped_nonce: Option<String> = row.get(0);
    assert!(
        stopped_nonce.is_some(),
        "expected stoppedNonce to be set after PTY close/SIGHUP"
    );
}

/// Job 9d-b: on a real PTY, 1st Ctrl+C prints the waiting line and records `stoppedNonce`;
/// an early 2nd Ctrl+C (400 ms < 2 s) is ignored; a 2nd Ctrl+C after 2 s cuts drain short and exits 0.
#[tokio::test]
async fn d2_real_worker_pty_second_ctrl_c_cuts_drain_short() {
    let admin = connect_admin().await;
    reset_tables(&admin).await;

    let org_id = new_org(&admin, 5, true).await;
    let flow_id = new_flow(&admin, org_id).await;
    let run_id = new_run(
        &admin,
        flow_id,
        "DEFAULT",
        Some(&["generic.webhook_trigger@1", "core.delay@4"]),
        delay_60s_snapshot(),
        json!({ "trig": { "body": {}, "headers": {}, "query": {} } }),
    )
    .await;

    let port = free_port().await;
    let fb_dir = std::env::temp_dir().join(format!("kf-d2-pty-cc-{}", Uuid::new_v4()));
    let term_dir = fb_dir.join("term");
    let art_dir = fb_dir.join("art");
    let _ = std::fs::create_dir_all(&term_dir);
    let _ = std::fs::create_dir_all(&art_dir);
    let bin = env!("CARGO_BIN_EXE_kf-worker");
    let db_url = pg_worker_url();
    let rurl = redis_url();

    let py_script = r#"
import fcntl, json, os, pty, select, subprocess, sys, termios, time
bin_path, port, db_url, redis_url, term_dir, art_dir, ctrl_file = sys.argv[1:]
master, slave = pty.openpty()
def setup():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
env = dict(os.environ)
env.update({
    "DATABASE_URL": db_url,
    "REDIS_URL": redis_url,
    "WORKER_POLL_INTERVAL_MS": "20",
    "WORKER_SHUTDOWN_DRAIN_TIMEOUT_S": "25",
    "WORKER_HEALTH_PORT": port,
    "WORKER_STABLE_ID": "kf-pty-cc-test",
    "TERMINAL_FALLBACK_DIR": term_dir,
    "ARTIFACT_FALLBACK_DIR": art_dir,
    "SVC_INTERNAL_URL": "http://127.0.0.1:1",
    "SVC_INTERNAL_TOKEN": "test-token",
    "NODE_ENV": "test",
})
p = subprocess.Popen([bin_path], stdin=slave, stdout=slave, stderr=slave, env=env, preexec_fn=setup, close_fds=True)
os.close(slave)
buf = bytearray()
def pump(dt):
    end = time.time() + dt
    while time.time() < end:
        rem = max(0.0, end - time.time())
        r, _, _ = select.select([master], [], [], min(0.05, rem))
        if r:
            try:
                chunk = os.read(master, 4096)
                if chunk: buf.extend(chunk)
            except OSError:
                break
deadline = time.time() + 30
while not os.path.exists(ctrl_file) and time.time() < deadline:
    if p.poll() is not None:
        print(json.dumps({"error": "exited_early", "rc": p.returncode}))
        sys.exit(2)
    pump(0.05)
if not os.path.exists(ctrl_file):
    p.kill()
    print(json.dumps({"error": "timeout_waiting_for_ctrl_file"}))
    sys.exit(3)
t0 = time.time()
os.write(master, b'\x03')  # 1st Ctrl+C
pump(0.4)
os.write(master, b'\x03')  # Early 2nd Ctrl+C (400 ms < SAME_SIGNAL_MS 2000 ms) — must be ignored!
pump(0.8)
alive_at_1200ms = (p.poll() is None)
pump(1.1)
os.write(master, b'\x03')  # 2nd Ctrl+C after 2.3 s — must cut drain short!
end_wait = time.time() + 10
while p.poll() is None and time.time() < end_wait:
    pump(0.05)
if p.poll() is None:
    p.kill()
    rc = -9
else:
    rc = p.returncode
elapsed_ms = int((time.time() - t0) * 1000)
try: os.close(master)
except OSError: pass
print(json.dumps({
    "rc": rc,
    "aliveAt1200ms": alive_at_1200ms,
    "elapsedMs": elapsed_ms,
    "output": buf.decode("utf-8", "replace"),
}))
"#;

    let ctrl_file = fb_dir.join("sig-now");
    let py = tokio::process::Command::new("python3")
        .args([
            "-c",
            py_script,
            bin,
            &port.to_string(),
            &db_url,
            &rurl,
            &term_dir.display().to_string(),
            &art_dir.display().to_string(),
            &ctrl_file.display().to_string(),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn python3 PTY harness");

    wait_worker_ready_port(port).await;
    wait_run_running(&admin, run_id).await;

    std::fs::write(&ctrl_file, b"go").unwrap();

    let out = py.wait_with_output().await.expect("wait python3 PTY harness");
    let _ = std::fs::remove_dir_all(&fb_dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "python PTY harness failed: stdout={stdout} stderr={stderr}");
    let report: Value = serde_json::from_str(stdout.trim()).expect("parse PTY JSON report");
    let pty_out = report["output"].as_str().unwrap_or("");
    assert!(
        pty_out.contains("Waiting for 1 run to finish, up to 17 s. Press Ctrl+C again to stop now."),
        "missing TTY waiting line in PTY output:\n{pty_out}"
    );
    assert_eq!(
        report["aliveAt1200ms"], true,
        "early 2nd Ctrl+C at 400ms should have been ignored: {report}"
    );
    assert_eq!(report["rc"], 0, "expected exit 0 after 2nd Ctrl+C: {report}");
    let elapsed_ms = report["elapsedMs"].as_u64().unwrap_or(99_999);
    assert!(
        elapsed_ms < 8_000,
        "2nd Ctrl+C should have cut 17s drain short, took {elapsed_ms}ms: {report}"
    );

    let row = admin
        .query_one(
            r#"SELECT "stoppedNonce" FROM flow_runs WHERE "flowRunId" = $1"#,
            &[&run_id],
        )
        .await
        .expect("query stoppedNonce");
    let stopped_nonce: Option<String> = row.get(0);
    assert!(
        stopped_nonce.is_some(),
        "expected stoppedNonce to be set after Ctrl+C"
    );
}
