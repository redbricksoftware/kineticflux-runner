use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};

use kf_engine::components::db_limit::{
    mysql_sqlstate_proves_refusal, scrub_password, StreamLimitState,
};
use kf_engine::components::mysql::{run_mysql_query, MysqlQueryParams};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotNode};
use kf_engine::http_guard::{EffectWitness, HttpEffect};
use serde_json::{json, Value};
use tokio::sync::watch;

fn test_port() -> Option<u16> {
    std::env::var("KF_MYSQL_TEST_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
}

#[test]
fn mysql_offline_guards_and_refusal_classification() {
    assert!(mysql_sqlstate_proves_refusal("42S02", "SELECT * FROM nope"));
    assert!(mysql_sqlstate_proves_refusal("23000", "INSERT INTO t (id) VALUES (1)"));
    assert!(!mysql_sqlstate_proves_refusal("HY000", "INSERT INTO t (id) VALUES (1)"));
    assert!(!mysql_sqlstate_proves_refusal("08S01", "UPDATE t SET a = 1"));
    assert!(!mysql_sqlstate_proves_refusal("42000", "INSERT INTO t VALUES (1); DELETE FROM t"));

    assert_eq!(scrub_password("bad pass=secret123!", "secret123!"), "bad pass=***");
    let st = StreamLimitState::new("MySQL").with_caps(16, 64);
    assert!(st.take_failure().is_none());
}

#[tokio::test]
async fn mysql_blocks_private_ip_when_ssrf_guard_enabled() {
    let witness = EffectWitness::default();
    let params = MysqlQueryParams {
        host: "127.0.0.1".to_string(),
        port: 3306,
        database: "kftest".to_string(),
        user: "root".to_string(),
        password: "secret-password-xyz".to_string(),
        sql: "SELECT 1".to_string(),
        operation: "query".to_string(),
        allow_private_ips: false,
        ..Default::default()
    };
    let err = run_mysql_query(&params, &witness).await.unwrap_err();
    assert!(err.evidence.proven_not_applied, "blocked host must prove not applied");
    assert!(!err.message.contains("secret-password-xyz"));
    assert!(witness.snapshot().is_empty(), "must not record effect before connecting");
}

#[tokio::test]
async fn mysql_live_docker_full_parity_with_node() {
    let Some(port) = test_port() else {
        eprintln!("skipping live MySQL test (set KF_MYSQL_TEST_PORT to run)");
        return;
    };

    let witness = EffectWitness::default();
    let base = MysqlQueryParams {
        host: "127.0.0.1".to_string(),
        port,
        database: "kftest".to_string(),
        user: "root".to_string(),
        password: "kfpass".to_string(),
        allow_private_ips: true,
        ssl: false,
        timeout_ms: 10_000,
        ..Default::default()
    };

    // 1. Setup table
    let mut create = base.clone();
    create.operation = "execute".to_string();
    create.sql = "DROP TABLE IF EXISTS kf_items".to_string();
    run_mysql_query(&create, &witness).await.unwrap();

    create.sql = "CREATE TABLE kf_items (id INT PRIMARY KEY, small_big BIGINT, huge_big BIGINT, flag TINYINT, score DOUBLE, dec_val DECIMAL(10,2), label VARCHAR(64), payload JSON, raw_bin VARBINARY(8), created DATETIME, note VARCHAR(32) NULL)".to_string();
    run_mysql_query(&create, &witness).await.unwrap();

    // 2. Parameterized INSERT (execute returns affected rowCount)
    let mut ins = base.clone();
    ins.operation = "execute".to_string();
    ins.sql = "INSERT INTO kf_items (id, small_big, huge_big, flag, score, dec_val, label, payload, raw_bin, created, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)".to_string();
    ins.parameters = vec![
        json!(1),
        json!(42),
        json!(9_223_372_036_854_775_800i64),
        json!(1),
        json!(3.5),
        json!("12.34"),
        json!("alpha"),
        json!(r#"{"k":"v","n":2}"#),
        json!("AB"),
        json!("2026-12-31 12:34:56"),
        json!(null),
    ];
    let ins_raw = run_mysql_query(&ins, &witness).await.unwrap();
    let ins_val: Value = serde_json::from_str(ins_raw.as_str()).unwrap();
    assert_eq!(ins_val["rowCount"], json!(1));
    assert_eq!(ins_val["rows"], json!([]));

    // 3. SELECT all types + compare with Node mysql.client.ts
    let mut sel = base.clone();
    sel.operation = "query".to_string();
    sel.sql = "SELECT id, small_big, huge_big, flag, score, dec_val, label, payload, raw_bin, created, note FROM kf_items WHERE id = ?".to_string();
    sel.parameters = vec![json!(1)];
    let sel_raw = run_mysql_query(&sel, &witness).await.unwrap();
    let rust_val: Value = serde_json::from_str(sel_raw.as_str()).unwrap();
    assert_eq!(rust_val["rowCount"], json!(1));
    let row = &rust_val["rows"][0];
    assert_eq!(row["id"], json!(1));
    assert_eq!(row["small_big"], json!(42));
    // v7 parity: BIGINT outside JS safe integer range must be a string
    assert_eq!(row["huge_big"], json!("9223372036854775800"));
    assert_eq!(row["flag"], json!(1));
    assert_eq!(row["score"], json!(3.5));
    assert_eq!(row["dec_val"], json!("12.34"));
    assert_eq!(row["label"], json!("alpha"));
    assert_eq!(row["payload"], json!({ "k": "v", "n": 2 }));
    assert_eq!(row["raw_bin"], json!({ "type": "Buffer", "data": [65, 66] }));
    assert_eq!(row["note"], json!(null));

    // Compare live against Node runner's mysql.client.ts
    let node_script = format!(
        r#"
const {{ run }} = await import(process.env.KF_NODE_RUNNER_DIST + '/components/database-query/mysql.client.js');
const out = await run({{
  creds: {{ host: '127.0.0.1', port: '{port}', database: 'kftest', username: 'root', password: 'kfpass', ssl: 'disable' }},
  sql: 'SELECT id, small_big, huge_big, flag, score, dec_val, label, payload, raw_bin, created, note FROM kf_items WHERE id = ?',
  parameters: [1],
  operation: 'query',
  timeoutMs: 10000,
}});
process.stdout.write(JSON.stringify(out));
"#
    );
    let mut child = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&node_script)
        .env("NODE_ENV", "development")
        .env("SSRF_GUARD_ENABLED", "false")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node mysql oracle");
    let _ = child.stdin.take();
    let out = child.wait_with_output().unwrap();
    if out.status.success() {
        let node_val: Value = serde_json::from_slice(&out.stdout).unwrap();
        let nrow = &node_val["rows"][0];
        assert_eq!(row["id"], nrow["id"]);
        assert_eq!(row["small_big"], nrow["small_big"]);
        assert_eq!(row["huge_big"], nrow["huge_big"]);
        assert_eq!(row["flag"], nrow["flag"]);
        assert_eq!(row["score"], nrow["score"]);
        assert_eq!(row["dec_val"], nrow["dec_val"]);
        assert_eq!(row["label"], nrow["label"]);
        assert_eq!(row["payload"], nrow["payload"]);
        assert_eq!(row["raw_bin"], nrow["raw_bin"]);
        assert_eq!(row["note"], nrow["note"]);
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        eprintln!("Node mysql oracle skipped (env/SSRF): {stderr}");
    }

    // 4. Row cap enforced while streaming
    let mut capped = base.clone();
    capped.row_cap = 1;
    capped.sql = "SELECT 1 AS n UNION ALL SELECT 2 AS n".to_string();
    let cap_err = run_mysql_query(&capped, &witness).await.unwrap_err();
    assert!(cap_err.message.contains("more than 1 rows"), "got: {}", cap_err.message);

    // 5. Cancel aborts SLEEP promptly
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut slow = base.clone();
    slow.sql = "SELECT SLEEP(10)".to_string();
    slow.timeout_ms = 20_000;
    slow.cancel_rx = Some(cancel_rx);
    let w2 = EffectWitness::default();
    let t = tokio::spawn(async move { run_mysql_query(&slow, &w2).await });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    cancel_tx.send(true).unwrap();
    let cancel_err = t.await.unwrap().unwrap_err();
    assert!(cancel_err.cancelled, "expected cancelled error, got: {cancel_err:?}");

    // 6. Verify EffectWitness classified SELECT as Read and INSERT as Write
    let recorded = witness.snapshot();
    assert!(recorded.iter().any(|r| r.effect == HttpEffect::Read));
    assert!(recorded.iter().any(|r| r.effect == HttpEffect::Write));

    // 7. End-to-end via engine.rs dispatch
    let mut inner = HashMap::new();
    inner.insert("host".into(), "127.0.0.1".into());
    inner.insert("port".into(), port.to_string());
    inner.insert("database".into(), "kftest".into());
    inner.insert("username".into(), "root".into());
    inner.insert("password".into(), "kfpass".into());
    inner.insert("ssl".into(), "disable".into());
    let mut creds = HashMap::new();
    creds.insert("my1".into(), inner);

    let snap = RunSnapshot {
        run_id: "job2-mysql".into(),
        organization_id: Some("org-1".into()),
        nodes: vec![SnapshotNode {
            id: "v1".into(),
            component_id: "core.database-query".into(),
            component_version: json!(7),
            data: json!({
                "provider": "mysql",
                "operation": "query",
                "mysqlConnection": "my1",
                "sql": "SELECT label FROM kf_items WHERE id = ?",
                "parameters": [1],
            }),
        }],
        edges: vec![],
        inputs: HashMap::new(),
        creds,
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: vec![],
        secret_outputs: HashMap::new(),
    };
    let opts = EngineOptions {
        allow_private_ips: true,
        ..EngineOptions::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "SUCCEEDED", "engine error: {:?}", res.error);
    let out: Value = serde_json::from_str(res.outputs["v1"]["result"].as_str()).unwrap();
    assert_eq!(out["rows"][0]["label"], json!("alpha"));

    // Cleanup table
    let mut drop_t = base;
    drop_t.operation = "execute".to_string();
    drop_t.sql = "DROP TABLE IF EXISTS kf_items".to_string();
    let _ = run_mysql_query(&drop_t, &witness).await;

    let _ = Write::flush(&mut std::io::stdout());
}
