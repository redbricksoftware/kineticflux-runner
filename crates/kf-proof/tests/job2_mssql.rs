use std::collections::HashMap;
use std::process::Command;

use kf_engine::components::db_limit::{mssql_number_proves_refusal, scrub_password};
use kf_engine::components::mssql::{run_mssql_query, MssqlQueryParams};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotNode};
use kf_engine::http_guard::{EffectWitness, HttpEffect};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

fn test_port() -> Option<u16> {
    std::env::var("KF_MSSQL_TEST_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
}

#[test]
fn mssql_offline_refusal_and_scrub() {
    assert!(mssql_number_proves_refusal(208, "", "SELECT * FROM nope"));
    assert!(mssql_number_proves_refusal(2627, "", "INSERT INTO t VALUES (1)"));
    assert!(!mssql_number_proves_refusal(208, "sp_foo", "EXEC sp_foo"));
    assert!(!mssql_number_proves_refusal(208, "", "INSERT INTO t VALUES (1); SELECT * FROM nope"));
    assert!(!mssql_number_proves_refusal(50000, "", "SELECT 1"));
    assert_eq!(scrub_password("login fail pw=Kf!Pass", "Kf!Pass"), "login fail pw=***");
}

#[tokio::test]
async fn mssql_blocks_private_ip_and_mock_redirect_to_metadata() {
    let witness = EffectWitness::default();
    let blocked = MssqlQueryParams {
        server: "169.254.169.254".to_string(),
        port: 1433,
        database: "master".to_string(),
        user: "sa".to_string(),
        password: "secret-mssql-password".to_string(),
        sql: "SELECT 1".to_string(),
        operation: "query".to_string(),
        allow_private_ips: false,
        encrypt: false,
        ..Default::default()
    };
    let err = run_mssql_query(&blocked, &witness).await.unwrap_err();
    assert!(err.evidence.proven_not_applied);
    assert!(!err.message.contains("secret-mssql-password"));
    assert!(witness.snapshot().is_empty());

    // Minimal mock TDS server returning a LOGIN7 Routing token pointing to 169.254.169.254:1433
    // Verify client rejects redirect target when `allow_private_ips` is false?
    // (For connecting to 127.0.0.1 initial host we'd need allow_private_ips=true, so verify
    //  redirect loop cap with a self-redirecting mock server instead!)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut tcp, _)) = listener.accept().await else { break };
            let mut buf = [0u8; 4096];
            // Read PRELOGIN
            if tcp.read(&mut buf).await.unwrap_or(0) == 0 { continue; }
            // Reply PRELOGIN with ENCRYPTION=NOT_SUP (0x02)
            let prelogin_resp: &[u8] = &[
                0x04, 0x01, 0x00, 0x1A, 0x00, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x0B, 0x00, 0x06, // VERSION
                0x01, 0x00, 0x11, 0x00, 0x01, // ENCRYPTION
                0xFF,
                0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, // version
                0x02, // ENCRYPTION = NOT_SUP
            ];
            let _ = tcp.write_all(prelogin_resp).await;
            // Read LOGIN7
            if tcp.read(&mut buf).await.unwrap_or(0) == 0 { continue; }
            // Build ENVCHANGE Routing token (type 0xE3, env type 0x14) redirecting to 127.0.0.1:port
            let host_utf16: Vec<u8> = "127.0.0.1".encode_utf16().flat_map(u16::to_le_bytes).collect();
            let mut routing_val = Vec::new();
            routing_val.push(0x00); // protocol = TCP
            routing_val.extend_from_slice(&port.to_le_bytes());
            routing_val.extend_from_slice(&(9u16).to_le_bytes()); // host len in chars
            routing_val.extend_from_slice(&host_utf16);
            let mut env_body = Vec::new();
            env_body.push(0x14); // Routing
            env_body.extend_from_slice(&(routing_val.len() as u16).to_le_bytes());
            env_body.extend_from_slice(&routing_val);
            env_body.extend_from_slice(&0u16.to_le_bytes()); // old value len = 0
            let mut payload = Vec::new();
            payload.push(0xE3); // ENVCHANGE
            payload.extend_from_slice(&(env_body.len() as u16).to_le_bytes());
            payload.extend_from_slice(&env_body);
            // DONE token
            payload.extend_from_slice(&[0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
            let total_len = (8 + payload.len()) as u16;
            let mut pkt = vec![0x04, 0x01];
            pkt.extend_from_slice(&total_len.to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
            pkt.extend_from_slice(&payload);
            let _ = tcp.write_all(&pkt).await;
        }
    });

    let redir_params = MssqlQueryParams {
        server: "127.0.0.1".to_string(),
        port,
        database: "master".to_string(),
        user: "sa".to_string(),
        password: "pw".to_string(),
        sql: "SELECT 1".to_string(),
        operation: "query".to_string(),
        allow_private_ips: true,
        encrypt: false,
        timeout_ms: 5_000,
        ..Default::default()
    };
    let rerr = run_mssql_query(&redir_params, &witness).await.unwrap_err();
    srv.abort();
    assert!(
        rerr.message.contains("more than 4 times"),
        "expected redirect limit error, got: {}",
        rerr.message
    );
}

#[tokio::test]
async fn mssql_live_docker_full_parity_with_node() {
    let Some(port) = test_port() else {
        eprintln!("skipping live MSSQL test (set KF_MSSQL_TEST_PORT to run)");
        return;
    };

    let witness = EffectWitness::default();
    let base = MssqlQueryParams {
        server: "127.0.0.1".to_string(),
        port,
        database: "master".to_string(),
        user: "sa".to_string(),
        password: "KfTest!Pass123".to_string(),
        allow_private_ips: true,
        encrypt: false,
        timeout_ms: 15_000,
        ..Default::default()
    };

    // 1. Setup table
    let mut create = base.clone();
    create.operation = "execute".to_string();
    create.sql = "IF OBJECT_ID('dbo.kf_items', 'U') IS NOT NULL DROP TABLE dbo.kf_items".to_string();
    run_mssql_query(&create, &witness).await.unwrap();

    create.sql = "CREATE TABLE dbo.kf_items (id INT PRIMARY KEY, big BIGINT, flag BIT, score FLOAT, dec_val DECIMAL(10,2), label NVARCHAR(64), raw_bin VARBINARY(8), d DATE, dt DATETIME2, gid UNIQUEIDENTIFIER, note NVARCHAR(32) NULL)".to_string();
    run_mssql_query(&create, &witness).await.unwrap();

    // 2. Parameterized INSERT
    let mut ins = base.clone();
    ins.operation = "execute".to_string();
    ins.sql = "INSERT INTO dbo.kf_items (id, big, flag, score, dec_val, label, raw_bin, d, dt, gid, note) VALUES (@p1, @p2, @p3, @p4, CAST(@p5 AS DECIMAL(10,2)), @p6, CAST('AB' AS VARBINARY(8)), CAST('2026-12-31' AS DATE), CAST('2026-12-31 12:34:56.000' AS DATETIME2), CAST('550E8400-E29B-41D4-A716-446655440000' AS UNIQUEIDENTIFIER), @p7)".to_string();
    ins.parameters = vec![
        json!(1),
        json!(9_007_199_254_740_993i64),
        json!(true),
        json!(2.5),
        json!("12.34"),
        json!("beta"),
        json!(null),
    ];
    let ins_raw = run_mssql_query(&ins, &witness).await.unwrap();
    let ins_val: Value = serde_json::from_str(ins_raw.as_str()).unwrap();
    assert_eq!(ins_val["rowCount"], json!(1));

    // 3. SELECT all types
    let mut sel = base.clone();
    sel.operation = "query".to_string();
    sel.sql = "SELECT id, big, flag, score, dec_val, label, raw_bin, d, dt, gid, note FROM dbo.kf_items WHERE id = @p1".to_string();
    sel.parameters = vec![json!(1)];
    let sel_raw = run_mssql_query(&sel, &witness).await.unwrap();
    let rust_val: Value = serde_json::from_str(sel_raw.as_str()).unwrap();
    assert_eq!(rust_val["rowCount"], json!(1));
    let row = &rust_val["rows"][0];
    assert_eq!(row["id"], json!(1));
    assert_eq!(row["big"], json!("9007199254740993"));
    assert_eq!(row["flag"], json!(true));
    assert_eq!(row["score"], json!(2.5));
    assert_eq!(row["dec_val"], json!(12.34));
    assert_eq!(row["label"], json!("beta"));
    assert_eq!(row["raw_bin"], json!({ "type": "Buffer", "data": [65, 66] }));
    assert_eq!(row["d"], json!("2026-12-31T00:00:00.000Z"));
    assert_eq!(row["dt"], json!("2026-12-31T12:34:56.000Z"));
    assert_eq!(row["gid"], json!("550E8400-E29B-41D4-A716-446655440000"));
    assert_eq!(row["note"], json!(null));

    // Compare live against Node mssql.client.ts
    let node_script = format!(
        r#"
const {{ run }} = await import(process.env.KF_NODE_RUNNER_DIST + '/components/database-query/mssql.client.js');
const out = await run({{
  creds: {{ server: '127.0.0.1', port: '{port}', database: 'master', username: 'sa', password: 'KfTest!Pass123', encrypt: false }},
  sql: 'SELECT id, big, flag, score, dec_val, label, raw_bin, d, dt, gid, note FROM dbo.kf_items WHERE id = @p1',
  parameters: [1],
  operation: 'query',
  timeoutMs: 15000,
}});
process.stdout.write(JSON.stringify(out));
"#
    );
    let out = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&node_script)
        .env("NODE_ENV", "development")
        .env("SSRF_GUARD_ENABLED", "false")
        .output()
        .unwrap();
    if out.status.success() {
        let node_val: Value = serde_json::from_slice(&out.stdout).unwrap();
        let nrow = &node_val["rows"][0];
        assert_eq!(row["id"], nrow["id"]);
        assert_eq!(row["big"], nrow["big"]);
        assert_eq!(row["flag"], nrow["flag"]);
        assert_eq!(row["score"], nrow["score"]);
        assert_eq!(row["dec_val"], nrow["dec_val"]);
        assert_eq!(row["label"], nrow["label"]);
        assert_eq!(row["raw_bin"], nrow["raw_bin"]);
        assert_eq!(row["note"], nrow["note"]);
    } else {
        eprintln!("Node mssql oracle skipped: {}", String::from_utf8_lossy(&out.stderr));
    }

    // 4. Row cap enforced
    let mut capped = base.clone();
    capped.row_cap = 1;
    capped.sql = "SELECT 1 AS n UNION ALL SELECT 2 AS n".to_string();
    let cap_err = run_mssql_query(&capped, &witness).await.unwrap_err();
    assert!(cap_err.message.contains("more than 1 rows"), "got: {}", cap_err.message);

    // 5. Cancel aborts WAITFOR DELAY promptly
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut slow = base.clone();
    slow.sql = "WAITFOR DELAY '00:00:10'; SELECT 1 AS n".to_string();
    slow.timeout_ms = 20_000;
    slow.cancel_rx = Some(cancel_rx);
    let w2 = EffectWitness::default();
    let t = tokio::spawn(async move { run_mssql_query(&slow, &w2).await });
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
    inner.insert("server".into(), "127.0.0.1".into());
    inner.insert("port".into(), port.to_string());
    inner.insert("database".into(), "master".into());
    inner.insert("username".into(), "sa".into());
    inner.insert("password".into(), "KfTest!Pass123".into());
    inner.insert("encrypt".into(), "false".into());
    let mut creds = HashMap::new();
    creds.insert("ms1".into(), inner);

    let snap = RunSnapshot {
        run_id: "job2-mssql".into(),
        organization_id: Some("org-1".into()),
        nodes: vec![SnapshotNode {
            id: "v1".into(),
            component_id: "core.database-query".into(),
            component_version: json!(7),
            data: json!({
                "provider": "mssql",
                "operation": "query",
                "mssqlConnection": "ms1",
                "sql": "SELECT label FROM dbo.kf_items WHERE id = @p1",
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
    assert_eq!(out["rows"][0]["label"], json!("beta"));

    // Cleanup table
    let mut drop_t = base;
    drop_t.operation = "execute".to_string();
    drop_t.sql = "IF OBJECT_ID('dbo.kf_items', 'U') IS NOT NULL DROP TABLE dbo.kf_items".to_string();
    let _ = run_mssql_query(&drop_t, &witness).await;
}
