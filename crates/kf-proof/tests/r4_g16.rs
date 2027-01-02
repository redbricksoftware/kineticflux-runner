//! R4 Group G16 replay & B1/B2 contract tests (9 actions: BigQuery 3, Databricks 3, Snowflake 3).
//!
//! - BigQuery (3) + Databricks passthrough (1): exact replay of Node recordings (70 cases).
//! - Databricks SQL (2, Decision B2): Statement Execution API wire tests + cluster refusal +
//!   external link fetch with ZERO `Authorization` header proof.
//! - Snowflake (3, Decision B1): SQL API v2 wire tests + `SNOWFLAKE_PASSWORD` refusal +
//!   independent `KEYPAIR_JWT` SPKI/RS256 verification.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kf_engine::connectors::groups::g16::databricks::{
    convert_db_cell, extract_warehouse_id, redact_databricks_secret, refuses_path,
    substitute_sql_params, workspace_host,
};
use kf_engine::connectors::groups::g16::snowflake::{
    convert_sf_cell, convert_sf_cell_with_params, decode_sf_body, find_file_transfer_statement,
    redact_snowflake_secret, SfFormatParams,
};
use kf_engine::connectors::registry::{execute, repeat_safety, ConnectorContext};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_engine::http_guard::{EffectWitness, GuardedResponse, HttpGuardOptions};
use kf_engine::repeat_safety::{EffectScope, ErrorEvidence, RepeatSafety, RepeatWhen};
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const FIXED_CLOCK: &str = "2026-01-01T00:00:00.000Z";

fn wire_compatible_g16_files() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("recordings")
        .join("g16");
    [
        "bigquery.bigquery-insert-rows.json",
        "bigquery.bigquery-load-from-gcs.json",
        "bigquery.bigquery-query.json",
        "databricks.databricks_api_request.json",
    ]
    .into_iter()
    .map(|f| dir.join(f))
    .collect()
}

fn append_wire_dump(
    case_id: &str,
    method: &str,
    target: &str,
    host: Option<&str>,
    headers: &[(String, String)],
    body: &[u8],
    creds: &Value,
) {
    let Ok(path) = std::env::var("KF_WIRE_DUMP") else {
        return;
    };
    if path.is_empty() {
        return;
    }
    let body_hex: String = body.iter().map(|b| format!("{b:02x}")).collect();
    let line = json!({
        "c": case_id,
        "method": method,
        "target": target,
        "host": host,
        "headers": headers,
        "body": body_hex,
        "creds": creds,
    });
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write as _;
        let _ = writeln!(f, "{line}");
    }
}

async fn spawn_mock_server(
    handler: impl Fn(String, String, Vec<(String, String)>, Vec<u8>) -> (u16, Vec<(String, String)>, Vec<u8>)
        + Send
        + Sync
        + 'static,
) -> (u16, Arc<Mutex<Vec<(String, String, Vec<(String, String)>, Vec<u8>)>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap_c = Arc::clone(&cap_c);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                let end = loop {
                    match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                        Ok(Ok(n)) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break p;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let mut lines = head.split("\r\n");
                let mut parts = lines.next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let target = parts.next().unwrap_or("/").to_string();
                let mut hdrs = Vec::new();
                let mut cl = 0usize;
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        let lk = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_string();
                        if lk == "content-length" {
                            cl = val.parse().unwrap_or(0);
                        }
                        hdrs.push((lk, val));
                    }
                }
                let mut body = buf[end + 4..].to_vec();
                while body.len() < cl {
                    match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => body.extend_from_slice(&tmp[..n]),
                    }
                }
                body.truncate(cl);
                cap_c.lock().unwrap().push((method.clone(), target.clone(), hdrs.clone(), body.clone()));
                let (status, rhdrs, rbody) = handler(method, target, hdrs, body);
                let mut resp = format!("HTTP/1.1 {status} Status\r\n");
                for (k, v) in rhdrs {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str(&format!("content-length: {}\r\nconnection: close\r\n\r\n", rbody.len()));
                let _ = sock.write_all(resp.as_bytes()).await;
                if !rbody.is_empty() {
                    let _ = sock.write_all(&rbody).await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, captured, handle)
}

#[test]
fn r4_g16_wire_compatible_recordings_match_node() {
    let files = wire_compatible_g16_files();
    let summary = kf_proof::recording_replay::replay_group_files(&files);
    println!(
        "R4 g16 (BQ+DBpt): steps={} cases={} ordinary_ok={} unreadable_clean_errors={} diffs={}",
        summary.steps,
        summary.cases,
        summary.ordinary_ok,
        summary.unreadable_clean_errors.len(),
        summary.diffs.len()
    );
    for d in summary.diffs.iter().take(25) {
        println!("  DIFF: {d}");
    }
    assert_eq!(summary.steps, 4);
    assert!(summary.diffs.is_empty(), "R4 g16 replay failed with {} diffs", summary.diffs.len());
}

#[test]
fn r4_g16_independent_bigquery_jwt_matches_node_recordings() {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine as _;

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("recordings")
        .join("g16");
    let mut checked = 0usize;
    let mut failed = Vec::new();
    for name in [
        "bigquery.bigquery-insert-rows.json",
        "bigquery.bigquery-load-from-gcs.json",
        "bigquery.bigquery-query.json",
    ] {
        let doc: Value = serde_json::from_slice(&std::fs::read(dir.join(name)).unwrap()).unwrap();
        let comp = doc["component"].as_str().unwrap_or("");
        for case in doc["cases"].as_array().unwrap() {
            let cname = case["name"].as_str().unwrap_or("");
            let sa = case["connection"]["creds"]["serviceAccountJson"]
                .as_str()
                .unwrap_or("");
            for (i, req) in case["requests"].as_array().into_iter().flatten().enumerate() {
                let u = url::Url::parse(req["url"].as_str().unwrap()).unwrap();
                if u.host_str() == Some("oauth2.googleapis.com") && u.path() == "/token" {
                    let body = req["bodyBase64"]
                        .as_str()
                        .and_then(|b| B64_STD.decode(b).ok())
                        .unwrap_or_default();
                    checked += 1;
                    match kf_proof::wire_signatures::verify_google_jwt_assertion(&body, sa) {
                        Ok(claims) => {
                            if claims["scope"].as_str() != Some("https://www.googleapis.com/auth/bigquery") {
                                failed.push(format!("{comp}::{cname}[{i}]: wrong scope {claims}"));
                            }
                        }
                        Err(e) => failed.push(format!("{comp}::{cname}[{i}]: {e}")),
                    }
                }
            }
        }
    }
    println!("NODE G16 BigQuery JWT verified: checked={checked} failed={}", failed.len());
    assert_eq!(checked, 48);
    assert!(failed.is_empty(), "BigQuery JWT failures: {failed:?}");
}

#[test]
fn r4_g16_repeat_safety_all_9_actions() {
    assert_eq!(repeat_safety("bigquery.bigquery-insert-rows", &json!({})), RepeatSafety::Unsafe);
    assert_eq!(repeat_safety("bigquery.bigquery-load-from-gcs", &json!({})), RepeatSafety::Idempotent);
    assert_eq!(repeat_safety("bigquery.bigquery-query", &json!({ "query": "SELECT 1" })), RepeatSafety::ReadOnly);
    assert_eq!(repeat_safety("bigquery.bigquery-query", &json!({ "query": "INSERT INTO t VALUES (1)" })), RepeatSafety::Idempotent);

    assert_eq!(repeat_safety("databricks.databricks-insert-rows", &json!({})), RepeatSafety::Unsafe);
    assert_eq!(repeat_safety("databricks.databricks-query", &json!({ "query": "SELECT 1" })), RepeatSafety::ReadOnly);
    assert_eq!(repeat_safety("databricks.databricks-query", &json!({ "query": "DELETE FROM t" })), RepeatSafety::Unsafe);
    assert_eq!(repeat_safety("databricks.databricks_api_request", &json!({ "method": "GET" })), RepeatSafety::ReadOnly);
    assert_eq!(repeat_safety("databricks.databricks_api_request", &json!({ "method": "PUT" })), RepeatSafety::Unsafe);

    assert_eq!(repeat_safety("snowflake.snowflake-insert-rows", &json!({})), RepeatSafety::Unsafe);
    assert_eq!(repeat_safety("snowflake.snowflake-copy-into", &json!({})), RepeatSafety::Idempotent);
    assert_eq!(repeat_safety("snowflake.snowflake-query", &json!({ "query": "SELECT 1" })), RepeatSafety::ReadOnly);
    assert_eq!(repeat_safety("snowflake.snowflake-query", &json!({ "query": "INSERT INTO t VALUES (1)" })), RepeatSafety::Unsafe);
}

#[test]
fn r4_g16_databricks_b2_unit_and_wire_tests() {
    // Host & path guards.
    assert!(workspace_host("dbc-a.cloud.databricks.com", false).is_ok());
    assert!(workspace_host("adb-123.7.azuredatabricks.net:443", false).is_ok());
    assert!(workspace_host("app-1.aws.databricksapps.com", false).is_err());
    assert!(workspace_host("other-databricks.com", false).is_err());
    assert_eq!(workspace_host(" https://proxy.corp.example:8443/ ", true).unwrap(), "proxy.corp.example:8443");
    assert!(refuses_path("/driver-proxy-api/o/0/a/8080").is_some());
    assert!(refuses_path("/%64river-proxy-api%2Fo/0/a/8080").is_some());
    assert!(refuses_path("/api/2.0/driver-proxy-settings").is_none());
    assert!(refuses_path("/api/2.0/fs/files/Volumes/a/driver-proxy.log").is_none());

    // B2 warehouse extraction vs cluster refusal.
    assert_eq!(extract_warehouse_id("/sql/1.0/warehouses/abc123").unwrap(), "abc123");
    assert_eq!(extract_warehouse_id("/sql/1.0/endpoints/ep-9?o=42").unwrap(), "ep-9");
    let cluster_err = extract_warehouse_id("/sql/protocolv1/o/1234/0101-abc").unwrap_err();
    assert_eq!(cluster_err.code, "CONNECTOR_AUTH_FAILED");
    assert!(cluster_err.message.contains("cluster"));

    // SQL escaping & param substitution.
    let q = substitute_sql_params(
        "SELECT r'keep?raw', 'it''s?', \"col?\", `id?`, -- ?\n/* ? */ ?",
        &[json!("O'Brien\\x")],
    )
    .unwrap();
    assert!(q.ends_with("'O\\'Brien\\\\x'"), "got: {q}");
    assert!(substitute_sql_params("SELECT ?, ?", &[json!(1)]).is_err());
    assert!(substitute_sql_params("SELECT ?", &[json!(1), json!(2)]).is_err());

    // Redaction.
    let r = redact_databricks_secret("Bearer dapi1234567890 token=secretval");
    assert!(!r.contains("dapi1234567890") && !r.contains("secretval"));

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let ext_hit_auth = Arc::new(Mutex::new(Vec::<Vec<(String, String)>>::new()));
        let ext_auth_c = Arc::clone(&ext_hit_auth);
        let (ext_port, _ext_cap, ext_srv) = spawn_mock_server(move |_m, _t, hdrs, _b| {
            ext_auth_c.lock().unwrap().push(hdrs);
            let body = serde_json::to_vec(&json!([
                ["9007199254740993", "123.45", "true", "{\"k\":1}"],
                ["42", "99999999999999999.12345", "false", null]
            ]))
            .unwrap();
            (200, vec![("content-type".into(), "application/json".into())], body)
        })
        .await;

        let api_call_num = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n_c = Arc::clone(&api_call_num);
        let (api_port, api_cap, api_srv) = spawn_mock_server(move |method, target, _hdrs, _b| {
            if method == "GET" && target == "/redir-proxy" {
                return (307, vec![("location".into(), "/driver-proxy-api/o/0/a/8080".into())], vec![]);
            }
            if method == "POST" && target == "/api/2.0/sql/statements" {
                let n = n_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 0 {
                    return (
                        200,
                        vec![("content-type".into(), "application/json".into())],
                        serde_json::to_vec(&json!({
                            "statement_id": "stmt-1",
                            "status": { "state": "PENDING" }
                        }))
                        .unwrap(),
                    );
                }
                return (
                    200,
                    vec![("content-type".into(), "application/json".into())],
                    serde_json::to_vec(&json!({
                        "statement_id": "stmt-ins",
                        "status": { "state": "SUCCEEDED" }
                    }))
                    .unwrap(),
                );
            }
            if method == "GET" && target == "/api/2.0/sql/statements/stmt-1" {
                return (
                    200,
                    vec![("content-type".into(), "application/json".into())],
                    serde_json::to_vec(&json!({
                        "statement_id": "stmt-1",
                        "status": { "state": "SUCCEEDED" },
                        "manifest": {
                            "schema": {
                                "columns": [
                                    { "name": "big", "type_name": "BIGINT", "position": 0 },
                                    { "name": "dec", "type_name": "DECIMAL", "position": 1 },
                                    { "name": "ok", "type_name": "BOOLEAN", "position": 2 },
                                    { "name": "obj", "type_name": "STRUCT", "position": 3 }
                                ]
                            }
                        },
                        "result": {
                            "external_links": [
                                { "external_link": "https://storage.example.test/chunk-0" }
                            ]
                        }
                    }))
                    .unwrap(),
                );
            }
            (404, vec![], b"{}".to_vec())
        })
        .await;

        let mut opts = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            ..Default::default()
        };
        opts.test_origin_rewrites.insert("https://dbc-a.cloud.databricks.com".into(), format!("http://127.0.0.1:{api_port}"));
        opts.test_origin_rewrites.insert("https://storage.example.test".into(), format!("http://127.0.0.1:{ext_port}"));
        let conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "DATABRICKS_PAT".into(),
            creds: json!({
                "host": "dbc-a.cloud.databricks.com",
                "token": "dapi_invented_pat",
                "httpPath": "/sql/1.0/warehouses/wh-1"
            }),
        };
        let witness = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();

        // 1. Poll PENDING -> SUCCEEDED + external link with ZERO Authorization header + BIGINT/DECIMAL precision.
        let q_in = json!({ "query": "SELECT * FROM t WHERE name = ?", "params": ["Ada"], "maxRows": 100 });
        let q_out = execute(&ConnectorContext {
            component_id: "databricks.databricks-query",
            version: 7,
            inputs: &q_in,
            raw_inputs: &q_in,
            connection: Some(&conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("databricks-query B2 should succeed");
        assert_eq!(q_out["rows"][0]["big"], json!("9007199254740993"));
        assert_eq!(q_out["rows"][1]["big"], json!(42));
        assert_eq!(q_out["rows"][0]["dec"], json!(123.45));
        assert_eq!(q_out["rows"][1]["dec"], json!("99999999999999999.12345"));
        assert_eq!(q_out["rows"][0]["ok"], json!(true));
        assert_eq!(q_out["rows"][0]["obj"], json!({ "k": 1 }));

        // CRITICAL B2 SECURITY INVARIANT: external chunk request carries NO Authorization header!
        let ext_hdrs = ext_hit_auth.lock().unwrap();
        assert_eq!(ext_hdrs.len(), 1);
        assert!(
            !ext_hdrs[0].iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")),
            "external_link MUST NOT receive Authorization header, got: {:?}",
            ext_hdrs[0]
        );

        // 2. Insert rows union columns + NULL fill.
        let ins_in = json!({
            "catalog": "main",
            "schema": "s",
            "table": "tbl",
            "rows": [{ "a": 1 }, { "a": 2, "b": "O'Brien" }]
        });
        let ins_out = execute(&ConnectorContext {
            component_id: "databricks.databricks-insert-rows",
            version: 5,
            inputs: &ins_in,
            raw_inputs: &ins_in,
            connection: Some(&conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v2",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("databricks-insert-rows B2 should succeed");
        assert_eq!(ins_out, json!({ "insertedCount": 2 }));

        // 3. Same-origin redirect to /driver-proxy-api MUST be refused!
        let redir_in = json!({ "method": "GET", "path": "/redir-proxy" });
        let redir_err = execute(&ConnectorContext {
            component_id: "databricks.databricks_api_request",
            version: 3,
            inputs: &redir_in,
            raw_inputs: &redir_in,
            connection: Some(&conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v3",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect_err("redirect to /driver-proxy-api must be refused");
        assert_eq!(redir_err.code, "CONNECTOR_API_ERROR");
        assert!(redir_err.message.contains("cluster"), "got: {}", redir_err.message);
        assert!(api_cap.lock().unwrap().len() >= 3);

        ext_srv.abort();
        api_srv.abort();
    });
}

#[test]
fn r4_g16_snowflake_b1_unit_and_wire_tests() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write as _;

    // File transfer guard.
    assert_eq!(find_file_transfer_statement("PUT file:///tmp/x @%t"), Some("PUT"));
    assert_eq!(find_file_transfer_statement("SELECT 1; /* hi */ GET @%t /tmp"), Some("GET"));
    assert_eq!(find_file_transfer_statement("SELECT GET(v, 'k') FROM t"), None);
    assert_eq!(find_file_transfer_statement("DECLARE get := 1;"), None);
    let r = redact_snowflake_secret("Bearer tok123 password=pwsecret -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----");
    assert!(!r.contains("tok123") && !r.contains("pwsecret") && !r.contains("abc"));

    let test_pem = kf_proof::wire_signatures::expand_test_rsa_placeholder("$TEST_RSA_PRIVATE_KEY_PEM");
    let creds_json = json!({
        "account": "kfaccount",
        "username": "kf_user",
        "privateKey": test_pem,
        "database": "DB1",
        "warehouse": "WH1",
        "schema": "PUBLIC",
        "role": "ANALYST"
    });
    let conn = ResolvedConnectorCreds {
        vendor: None,
        auth_type: "SNOWFLAKE_KEYPAIR".into(),
        creds: creds_json.clone(),
    };
    let pw_conn = ResolvedConnectorCreds {
        vendor: None,
        auth_type: "SNOWFLAKE_PASSWORD".into(),
        creds: json!({ "account": "kfaccount", "username": "u", "password": "pw" }),
    };

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let q_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let qc = Arc::clone(&q_calls);
        let (port, captured, srv) = spawn_mock_server(move |method, target, _hdrs, body| {
            if method == "POST" && target.starts_with("/api/v2/statements?requestId=") {
                let bval: Value = serde_json::from_slice(&body).unwrap();
                let sql = bval["statement"].as_str().unwrap_or("");
                if sql.starts_with("COPY INTO ") {
                    return (
                        200,
                        vec![("content-type".into(), "application/json".into())],
                        serde_json::to_vec(&json!({
                            "statementHandle": "h-copy",
                            "resultSetMetaData": {
                                "rowType": [
                                    { "name": "file", "type": "text" },
                                    { "name": "status", "type": "text" },
                                    { "name": "rows_loaded", "type": "fixed", "scale": 0 }
                                ]
                            },
                            "data": [
                                ["a.csv", "LOADED", "5"],
                                ["b.csv", "LOADED", "2"]
                            ]
                        }))
                        .unwrap(),
                    );
                }
                if sql.starts_with("INSERT INTO ") {
                    return (
                        200,
                        vec![("content-type".into(), "application/json".into())],
                        serde_json::to_vec(&json!({
                            "statementHandle": "h-ins",
                            "resultSetMetaData": { "rowType": [] },
                            "data": []
                        }))
                        .unwrap(),
                    );
                }
                let n = qc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 0 {
                    return (
                        202,
                        vec![("content-type".into(), "application/json".into())],
                        serde_json::to_vec(&json!({ "statementHandle": "h-q1" })).unwrap(),
                    );
                }
            }
            if method == "GET" && target == "/api/v2/statements/h-q1" {
                return (
                    200,
                    vec![("content-type".into(), "application/json".into())],
                    serde_json::to_vec(&json!({
                        "statementHandle": "h-q1",
                        "resultSetMetaData": {
                            "rowType": [
                                { "name": "ID", "type": "fixed", "scale": 0 },
                                { "name": "AMT", "type": "fixed", "scale": 2 },
                                { "name": "OK", "type": "boolean" },
                                { "name": "DT", "type": "date" }
                            ],
                            "partitionInfo": [{}, {}]
                        },
                        "data": [["1", "12.50", "true", "20454"]]
                    }))
                    .unwrap(),
                );
            }
            if method == "GET" && target == "/api/v2/statements/h-q1?partition=1" {
                let raw = serde_json::to_vec(&json!({
                    "data": [["2", "3.00", "false", "20455"]]
                }))
                .unwrap();
                let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                enc.write_all(&raw).unwrap();
                let gz = enc.finish().unwrap();
                return (
                    200,
                    vec![
                        ("content-type".into(), "application/json".into()),
                        ("content-encoding".into(), "gzip".into()),
                    ],
                    gz,
                );
            }
            (404, vec![], b"{}".to_vec())
        })
        .await;

        let mut opts = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            ..Default::default()
        };
        opts.test_origin_rewrites
            .insert("https://kfaccount.snowflakecomputing.com".into(), format!("http://127.0.0.1:{port}"));
        let witness = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();

        // 1. B1: SNOWFLAKE_PASSWORD MUST be refused with 0 HTTP requests!
        let q_in = json!({ "query": "SELECT 1" });
        let pw_err = execute(&ConnectorContext {
            component_id: "snowflake.snowflake-query",
            version: 6,
            inputs: &q_in,
            raw_inputs: &q_in,
            connection: Some(&pw_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v0",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect_err("SNOWFLAKE_PASSWORD must be refused");
        assert_eq!(pw_err.code, "CONNECTOR_AUTH_FAILED");
        assert!(captured.lock().unwrap().is_empty());

        // 2. Async 202 polling + gzip partition 1 + type conversion.
        let q2_in = json!({ "query": "SELECT id, amt, ok, dt FROM t WHERE id > ?", "binds": [0], "maxRows": 100 });
        let q_out = execute(&ConnectorContext {
            component_id: "snowflake.snowflake-query",
            version: 6,
            inputs: &q2_in,
            raw_inputs: &q2_in,
            connection: Some(&conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("snowflake-query B1 should succeed");
        assert_eq!(q_out["rows"].as_array().unwrap().len(), 2);
        assert_eq!(q_out["rows"][0]["ID"], json!(1));
        assert_eq!(q_out["rows"][0]["AMT"], json!(12.5));
        assert_eq!(q_out["rows"][0]["OK"], json!(true));
        assert_eq!(q_out["rows"][0]["DT"], json!("2026-01-01"));
        assert_eq!(q_out["rows"][1]["ID"], json!(2));

        // 3. Insert rows.
        let ins_in = json!({ "database": "DB1", "schema": "PUBLIC", "table": "T", "rows": [{ "a": 1 }, { "a": 2, "b": "hi" }] });
        let ins_out = execute(&ConnectorContext {
            component_id: "snowflake.snowflake-insert-rows",
            version: 4,
            inputs: &ins_in,
            raw_inputs: &ins_in,
            connection: Some(&conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v2",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("snowflake-insert-rows B1 should succeed");
        assert_eq!(ins_out, json!({ "insertedCount": 2 }));

        // 4. Copy into.
        let cp_in = json!({ "database": "DB1", "schema": "PUBLIC", "table": "T", "stageUri": "@my_stage/a'b\\", "fileFormat": "CSV" });
        let cp_out = execute(&ConnectorContext {
            component_id: "snowflake.snowflake-copy-into",
            version: 3,
            inputs: &cp_in,
            raw_inputs: &cp_in,
            connection: Some(&conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v3",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("snowflake-copy-into B1 should succeed");
        assert_eq!(cp_out, json!({ "filesLoaded": 2, "rowsLoaded": 7, "status": "LOADED" }));

        // Verify EVERY Snowflake wire request's KEYPAIR_JWT cryptographically!
        let reqs = captured.lock().unwrap();
        // One of them asks for the time zone and the formats of the user.
        assert_eq!(reqs.len(), 6);
        for (m, t, hdrs, body) in reqs.iter() {
            kf_proof::wire_signatures::verify_snowflake_keypair_jwt(hdrs, "kfaccount", "kf_user", "$TEST_RSA_PRIVATE_KEY_PEM")
                .expect("Snowflake KEYPAIR_JWT must verify");
            append_wire_dump(
                "snowflake.snowflake-b1::wire",
                m,
                t,
                Some("kfaccount.snowflakecomputing.com"),
                hdrs,
                body,
                &creds_json,
            );
        }

        srv.abort();
    });
}

/// Job 15: Verify BigQuery, Databricks B2, and Snowflake B1 cancel promptly during retry/poll waits.
#[test]
fn r4_g16_cancel_during_poll_and_retry_waits() {
    use std::time::Instant;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let witness = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();
        let pem = kf_proof::wire_signatures::expand_test_rsa_placeholder("$TEST_RSA_PRIVATE_KEY_PEM");

        // 1. BigQuery query cancels during `jobComplete: false` poll wait and calls `/cancel`.
        let (port, cap, srv) = spawn_mock_server(|method, target, _hdrs, _body| {
            if method == "POST" && target == "/token" {
                return (200, vec![("content-type".into(), "application/json".into())], br#"{"access_token":"bq_tok","expires_in":3600,"token_type":"Bearer"}"#.to_vec());
            }
            if method == "POST" && target.contains("/jobs?") {
                return (200, vec![("content-type".into(), "application/json".into())], br#"{"jobReference":{"projectId":"kf-proj","jobId":"j-1","location":"US"},"status":{"state":"RUNNING"}}"#.to_vec());
            }
            if method == "GET" && target.contains("/queries/") {
                return (200, vec![("content-type".into(), "application/json".into())], br#"{"jobComplete":false}"#.to_vec());
            }
            if method == "POST" && target.contains("/cancel?") {
                return (200, vec![("content-type".into(), "application/json".into())], br#"{"job":{"status":{"state":"DONE"}}}"#.to_vec());
            }
            (404, vec![], b"{}".to_vec())
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://oauth2.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        opts.test_origin_rewrites.insert("https://bigquery.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        let bq_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "GOOGLE_SERVICE_ACCOUNT".into(),
            creds: json!({
                "projectId": "kf-proj",
                "serviceAccountJson": json!({
                    "type": "service_account",
                    "project_id": "kf-proj",
                    "private_key": pem,
                    "client_email": "rec@kf-proj.iam.gserviceaccount.com"
                }).to_string()
            }),
        };
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move { tokio::time::sleep(Duration::from_millis(30)).await; let _ = tx.send(true); });
        let st = Instant::now();
        let err = execute(&ConnectorContext {
            component_id: "bigquery.bigquery-query",
            version: 5,
            inputs: &json!({ "query": "SELECT 1" }),
            raw_inputs: &json!({ "query": "SELECT 1" }),
            connection: Some(&bq_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: Some(rx),
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        }).await.expect_err("BQ poll cancel must error");
        srv.abort();
        assert!(st.elapsed() < Duration::from_millis(250), "BQ cancel took {:?}", st.elapsed());
        assert_eq!(err.message, "BigQuery query aborted");
        assert!(cap.lock().unwrap().iter().any(|(m, t, _, _)| m == "POST" && t.contains("/cancel?")));

        // 2. Databricks B2 cancels immediately during poll wait and calls `/cancel`.
        let (port, cap, srv) = spawn_mock_server(|method, target, _hdrs, _body| {
            if method == "POST" && target == "/api/2.0/sql/statements" {
                return (200, vec![("content-type".into(), "application/json".into())], br#"{"statement_id":"st-1","status":{"state":"RUNNING"}}"#.to_vec());
            }
            if method == "POST" && target == "/api/2.0/sql/statements/st-1/cancel" {
                return (200, vec![("content-type".into(), "application/json".into())], b"{}".to_vec());
            }
            (404, vec![], b"{}".to_vec())
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://dbc-a.cloud.databricks.com".into(), format!("http://127.0.0.1:{port}"));
        let db_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "DATABRICKS_PAT".into(),
            creds: json!({ "host": "dbc-a.cloud.databricks.com", "token": "dapi_inv", "httpPath": "/sql/1.0/warehouses/w1" }),
        };
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move { tokio::time::sleep(Duration::from_millis(30)).await; let _ = tx.send(true); });
        let st = Instant::now();
        let err = execute(&ConnectorContext {
            component_id: "databricks.databricks-query",
            version: 7,
            inputs: &json!({ "query": "SELECT 1" }),
            raw_inputs: &json!({ "query": "SELECT 1" }),
            connection: Some(&db_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: Some(rx),
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v2",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        }).await.expect_err("DB poll cancel must error");
        srv.abort();
        assert!(st.elapsed() < Duration::from_millis(250), "DB cancel took {:?}", st.elapsed());
        assert_eq!(err.message, "Databricks statement cancelled");
        assert!(cap.lock().unwrap().iter().any(|(m, t, _, _)| m == "POST" && t.ends_with("/cancel")));

        // 3. Snowflake B1 cancels immediately during 202 poll wait and calls `/cancel`.
        let (port, cap, srv) = spawn_mock_server(|method, target, _hdrs, _body| {
            if method == "POST" && target.starts_with("/api/v2/statements?") {
                return (202, vec![("content-type".into(), "application/json".into())], br#"{"statementHandle":"h-1","message":"running"}"#.to_vec());
            }
            if method == "POST" && target == "/api/v2/statements/h-1/cancel" {
                return (200, vec![("content-type".into(), "application/json".into())], b"{}".to_vec());
            }
            (404, vec![], b"{}".to_vec())
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://kfaccount.snowflakecomputing.com".into(), format!("http://127.0.0.1:{port}"));
        let sf_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "SNOWFLAKE_KEYPAIR".into(),
            creds: json!({
                "account": "kfaccount",
                "username": "kf_user",
                "privateKey": pem,
                "database": "DB1",
                "warehouse": "WH1",
                "schema": "PUBLIC"
            }),
        };
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move { tokio::time::sleep(Duration::from_millis(30)).await; let _ = tx.send(true); });
        let st = Instant::now();
        let err = execute(&ConnectorContext {
            component_id: "snowflake.snowflake-query",
            version: 6,
            inputs: &json!({ "query": "SELECT 1" }),
            raw_inputs: &json!({ "query": "SELECT 1" }),
            connection: Some(&sf_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: Some(rx),
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v3",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        }).await.expect_err("SF poll cancel must error");
        srv.abort();
        assert!(st.elapsed() < Duration::from_millis(250), "SF cancel took {:?}", st.elapsed());
        assert_eq!(err.message, "Snowflake query cancelled");
        assert!(cap.lock().unwrap().iter().any(|(m, t, _, _)| m == "POST" && t.ends_with("/cancel")));
    });
}

fn gen_test_rsa_pem() -> String {
    kf_proof::wire_signatures::expand_test_rsa_placeholder("$TEST_RSA_PRIVATE_KEY_PEM")
}

fn gen_test_bq_sa_json() -> String {
    let pem = gen_test_rsa_pem();
    json!({
        "type": "service_account",
        "project_id": "kf-test-proj",
        "private_key_id": "k1",
        "private_key": pem,
        "client_email": "kf@kf-test-proj.iam.gserviceaccount.com",
        "token_uri": "https://oauth2.googleapis.com/token"
    })
    .to_string()
}

async fn spawn_raw_mock(
    handler: impl Fn(usize, String, String, Vec<(String, String)>, Vec<u8>) -> Option<(u16, Vec<(String, String)>, Vec<u8>)>
        + Send
        + Sync
        + 'static,
) -> (
    u16,
    Arc<Mutex<Vec<(String, String, Vec<(String, String)>, Vec<u8>)>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);
    let seq = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap_c = Arc::clone(&cap_c);
            let seq = Arc::clone(&seq);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                let end = loop {
                    match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                        Ok(Ok(n)) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break p;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let mut lines = head.split("\r\n");
                let mut parts = lines.next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let target = parts.next().unwrap_or("/").to_string();
                let mut hdrs = Vec::new();
                let mut cl = 0usize;
                for l in lines {
                    if let Some((k, v)) = l.split_once(':') {
                        let lk = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_string();
                        if lk == "content-length" {
                            cl = val.parse().unwrap_or(0);
                        }
                        hdrs.push((lk, val));
                    }
                }
                let mut body = buf[end + 4..].to_vec();
                while body.len() < cl {
                    match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => body.extend_from_slice(&tmp[..n]),
                    }
                }
                body.truncate(cl);
                let idx = seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                cap_c.lock().unwrap().push((method.clone(), target.clone(), hdrs.clone(), body.clone()));
                if let Some((status, rhdrs, rbody)) = handler(idx, method, target, hdrs, body) {
                    let mut resp = format!("HTTP/1.1 {status} Status\r\n");
                    for (k, v) in rhdrs {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str(&format!("content-length: {}\r\nconnection: close\r\n\r\n", rbody.len()));
                    let _ = sock.write_all(resp.as_bytes()).await;
                    if !rbody.is_empty() {
                        let _ = sock.write_all(&rbody).await;
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, captured, handle)
}

#[test]
fn r4_g16_job17_no_artificial_timeouts_or_poll_caps_and_jwt_refresh() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let witness = EffectWitness::default();
        let pem = gen_test_rsa_pem();

        // 1. Snowflake omits `"timeout"`, polls > 305 times, and refreshes JWT after 55 min.
        let sf_polls = Arc::new(AtomicUsize::new(0));
        let sf_polls_c = Arc::clone(&sf_polls);
        let sf_advance = Arc::new(AtomicBool::new(false));
        let sf_advance_c = Arc::clone(&sf_advance);
        let (port, cap, srv) = spawn_mock_server(move |method, target, _hdrs, _body| {
            if method == "POST" && target.starts_with("/api/v2/statements?") {
                return (202, vec![("content-type".into(), "application/json".into())], br#"{"statementHandle":"h-long"}"#.to_vec());
            }
            if method == "GET" && target == "/api/v2/statements/h-long" {
                let n = sf_polls_c.fetch_add(1, Ordering::SeqCst);
                if n == 150 {
                    sf_advance_c.store(true, Ordering::SeqCst);
                }
                if n < 305 {
                    return (202, vec![("content-type".into(), "application/json".into())], br#"{"statementHandle":"h-long"}"#.to_vec());
                }
                return (200, vec![("content-type".into(), "application/json".into())], br#"{"resultSetMetaData":{"rowType":[{"name":"N","type":"fixed","scale":0}]},"data":[["42"]]}"#.to_vec());
            }
            (404, vec![], b"{}".to_vec())
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://kfaccount.snowflakecomputing.com".into(), format!("http://127.0.0.1:{port}"));
        let sf_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "SNOWFLAKE_KEYPAIR".into(),
            creds: json!({
                "account": "kfaccount",
                "username": "kf_user",
                "privateKey": pem,
                "database": "DB1",
                "warehouse": "WH1",
                "schema": "PUBLIC"
            }),
        };
        let sf_clock = move || {
            if sf_advance.load(Ordering::SeqCst) {
                "2026-01-01T00:55:00.000Z".to_string()
            } else {
                FIXED_CLOCK.to_string()
            }
        };
        let out = execute(&ConnectorContext {
            component_id: "snowflake.snowflake-query",
            version: 6,
            inputs: &json!({ "query": "SELECT 42 AS N" }),
            raw_inputs: &json!({ "query": "SELECT 42 AS N" }),
            connection: Some(&sf_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &sf_clock,
            flow_run_id: "j17-sf-long",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        }).await.expect("SF >305 polls must succeed");
        srv.abort();
        assert_eq!(out["rows"], json!([{ "N": 42 }]));
        let (post_body, distinct_jwts_len) = {
            let reqs = cap.lock().unwrap();
            let pb: Value = serde_json::from_slice(&reqs[0].3).unwrap();
            let mut dj = std::collections::HashSet::new();
            for (_, _, hdrs, _) in reqs.iter() {
                if let Some((_, v)) = hdrs.iter().find(|(k, _)| k == "authorization") {
                    dj.insert(v.clone());
                }
            }
            (pb, dj.len())
        };
        assert!(post_body.get("timeout").is_none(), "Snowflake POST must omit timeout: {post_body}");
        assert_eq!(sf_polls.load(Ordering::SeqCst), 306);
        assert_eq!(distinct_jwts_len, 2, "expected JWT refresh mid-poll, got {distinct_jwts_len} distinct JWTs");

        // 2. Databricks polls > 605 times without cap and without charging poll bytes.
        let db_polls = Arc::new(AtomicUsize::new(0));
        let db_polls_c = Arc::clone(&db_polls);
        let pad = "p".repeat(500);
        let (port, _cap, srv) = spawn_mock_server(move |method, target, _hdrs, _body| {
            if method == "POST" && target == "/api/2.0/sql/statements" {
                return (200, vec![("content-type".into(), "application/json".into())], br#"{"statement_id":"st-long","status":{"state":"RUNNING"}}"#.to_vec());
            }
            if method == "GET" && target == "/api/2.0/sql/statements/st-long" {
                let n = db_polls_c.fetch_add(1, Ordering::SeqCst);
                if n < 605 {
                    let body = json!({ "statement_id": "st-long", "status": { "state": "RUNNING", "message": pad } });
                    return (200, vec![("content-type".into(), "application/json".into())], serde_json::to_vec(&body).unwrap());
                }
                let body = json!({
                    "statement_id": "st-long",
                    "status": { "state": "SUCCEEDED" },
                    "manifest": { "schema": { "columns": [{ "name": "N", "type_name": "LONG", "position": 0 }] } },
                    "result": { "data_array": [["7"]] }
                });
                return (200, vec![("content-type".into(), "application/json".into())], serde_json::to_vec(&body).unwrap());
            }
            (404, vec![], b"{}".to_vec())
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://dbc-a.cloud.databricks.com".into(), format!("http://127.0.0.1:{port}"));
        let db_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "DATABRICKS_PAT".into(),
            creds: json!({ "host": "dbc-a.cloud.databricks.com", "token": "dapi_inv", "httpPath": "/sql/1.0/warehouses/w1" }),
        };
        let clock = || FIXED_CLOCK.to_string();
        let out = execute(&ConnectorContext {
            component_id: "databricks.databricks-query",
            version: 7,
            inputs: &json!({ "query": "SELECT 7 AS N" }),
            raw_inputs: &json!({ "query": "SELECT 7 AS N" }),
            connection: Some(&db_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j17-db-long",
            vertex_id: "v2",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        }).await.expect("DB >605 polls must succeed");
        srv.abort();
        assert_eq!(out["rows"], json!([{ "N": 7 }]));
        assert_eq!(out["schema"], json!([{ "name": "N", "type": "BIGINT" }]));
        assert_eq!(db_polls.load(Ordering::SeqCst), 606);

        // 3. BigQuery refreshes OAuth2 token when clock advances 55 min mid-poll.
        let bq_tokens = Arc::new(AtomicUsize::new(0));
        let bq_tokens_c = Arc::clone(&bq_tokens);
        let bq_polls = Arc::new(AtomicUsize::new(0));
        let bq_polls_c = Arc::clone(&bq_polls);
        let bq_advance = Arc::new(AtomicBool::new(false));
        let bq_advance_c = Arc::clone(&bq_advance);
        let (port, cap, srv) = spawn_mock_server(move |method, target, _hdrs, _body| {
            if method == "POST" && target == "/token" {
                let n = bq_tokens_c.fetch_add(1, Ordering::SeqCst);
                let body = json!({ "access_token": format!("bq_tok_{n}"), "expires_in": 3600, "token_type": "Bearer" });
                return (200, vec![("content-type".into(), "application/json".into())], serde_json::to_vec(&body).unwrap());
            }
            if method == "POST" && target.contains("/jobs?") {
                return (200, vec![("content-type".into(), "application/json".into())], br#"{"jobReference":{"projectId":"kf-test-proj","jobId":"j-ref","location":"US"},"status":{"state":"RUNNING"}}"#.to_vec());
            }
            if method == "GET" && target.contains("/queries/") {
                let n = bq_polls_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    bq_advance_c.store(true, Ordering::SeqCst);
                    return (200, vec![("content-type".into(), "application/json".into())], br#"{"jobComplete":false}"#.to_vec());
                }
                return (200, vec![("content-type".into(), "application/json".into())], br#"{"jobComplete":true,"schema":{"fields":[{"name":"N","type":"INT64"}]},"rows":[{"f":[{"v":"9"}]}],"totalRows":"1"}"#.to_vec());
            }
            (404, vec![], b"{}".to_vec())
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://oauth2.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        opts.test_origin_rewrites.insert("https://bigquery.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        let bq_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "GOOGLE_SERVICE_ACCOUNT".into(),
            creds: json!({ "projectId": "kf-test-proj", "serviceAccountJson": gen_test_bq_sa_json() }),
        };
        let bq_clock = move || {
            if bq_advance.load(Ordering::SeqCst) {
                "2026-01-01T00:55:00.000Z".to_string()
            } else {
                FIXED_CLOCK.to_string()
            }
        };
        let out = execute(&ConnectorContext {
            component_id: "bigquery.bigquery-query",
            version: 5,
            inputs: &json!({ "query": "SELECT 9 AS N" }),
            raw_inputs: &json!({ "query": "SELECT 9 AS N" }),
            connection: Some(&bq_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &bq_clock,
            flow_run_id: "j17-bq-refresh",
            vertex_id: "v3",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        }).await.expect("BQ token refresh must succeed");
        srv.abort();
        assert_eq!(out["rows"], json!([{ "N": 9 }]));
        assert_eq!(bq_tokens.load(Ordering::SeqCst), 2, "expected 2 OAuth2 token mints");
        let last_auth = cap.lock().unwrap().iter().rev().find(|(m, t, _, _)| m == "GET" && t.contains("/queries/"))
            .and_then(|(_, _, h, _)| h.iter().find(|(k, _)| k == "authorization").map(|(_, v)| v.clone()));
        assert_eq!(last_auth.as_deref(), Some("Bearer bq_tok_1"));
    });
}

#[test]
fn r4_g16_job17_snowflake_batch_binds_marks_applied_after_first_row() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let witness = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();
        let pem = gen_test_rsa_pem();
        let post_cnt = Arc::new(AtomicUsize::new(0));
        let post_c = Arc::clone(&post_cnt);
        let (port, _cap, srv) = spawn_mock_server(move |method, target, _hdrs, _body| {
            if method == "POST" && target.starts_with("/api/v2/statements?") {
                let n = post_c.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    return (200, vec![("content-type".into(), "application/json".into())], br#"{"resultSetMetaData":{"rowType":[{"name":"number of rows inserted","type":"fixed","scale":0}]},"data":[["1"]]}"#.to_vec());
                }
                return (422, vec![("content-type".into(), "application/json".into())], br#"{"code":"001003","sqlState":"23505","message":"Duplicate key"}"#.to_vec());
            }
            (404, vec![], b"{}".to_vec())
        }).await;

        let scope = EffectScope::new("v1".into(), RepeatSafety::Unsafe, None);
        let mut opts = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            effect_scope: Some(Arc::clone(&scope)),
            ..Default::default()
        };
        opts.test_origin_rewrites.insert("https://kfaccount.snowflakecomputing.com".into(), format!("http://127.0.0.1:{port}"));
        let sf_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "SNOWFLAKE_KEYPAIR".into(),
            creds: json!({
                "account": "kfaccount",
                "username": "kf_user",
                "privateKey": pem,
                "database": "DB1",
                "warehouse": "WH1",
                "schema": "PUBLIC"
            }),
        };
        let inputs = json!({ "query": "UPDATE t SET a = ? WHERE b = ?", "binds": [["a", 1], ["b", 2], ["c", 3]] });
        let err = execute(&ConnectorContext {
            component_id: "snowflake.snowflake-query",
            version: 6,
            inputs: &inputs,
            raw_inputs: &inputs,
            connection: Some(&sf_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j17-sf-batch",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        }).await.expect_err("row 3 failure must error");
        assert_eq!(post_cnt.load(Ordering::SeqCst), 3);
        assert!(err.repeat_unsafe);
        assert!(!err.retryable);
        assert!(err.message.contains("2 of 3 row(s) were already applied"), "got: {}", err.message);
        assert!(!scope.may_repeat_after(&ErrorEvidence::default(), RepeatWhen::Later));
        assert!(scope.may_have_changed(&ErrorEvidence::default()));

        // Engine retryOnFail must issue ZERO retries after row 3 fails.
        post_cnt.store(0, Ordering::SeqCst);
        let mut rw = std::collections::HashMap::new();
        rw.insert("https://kfaccount.snowflakecomputing.com".into(), format!("http://127.0.0.1:{port}"));
        let eopts = EngineOptions {
            clock: Arc::new(|| FIXED_CLOCK.to_string()),
            test_origin_rewrites: rw,
            collect_events: true,
            ..Default::default()
        };
        let conn_id = "11111111-1111-4111-8111-111111111111";
        let snap: RunSnapshot = serde_json::from_value(json!({
            "runId": "j17-sf-batch-engine",
            "creds": { conn_id: {
                "authType": "SNOWFLAKE_KEYPAIR",
                "account": "kfaccount",
                "username": "kf_user",
                "privateKey": gen_test_rsa_pem(),
                "database": "DB1",
                "warehouse": "WH1",
                "schema": "PUBLIC"
            }},
            "nodes": [{
                "id": "v1",
                "componentId": "snowflake.snowflake-query",
                "componentVersion": 6,
                "data": {
                    "connectorInstanceId": conn_id,
                    "query": "UPDATE t SET a = ? WHERE b = ?",
                    "binds": [["a", 1], ["b", 2], ["c", 3]],
                    "errorPolicy": { "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0, "onError": "stop" }
                }
            }],
            "edges": []
        })).unwrap();
        let res = execute_run(&snap, &std::collections::HashMap::new(), &eopts).await;
        srv.abort();
        assert_eq!(res.status, "FAILED");
        assert_eq!(post_cnt.load(Ordering::SeqCst), 3, "engine must not retry batch after row 0 applied");
        assert_eq!(res.events.iter().filter(|e| e.event_type == "vertex-retrying").count(), 0);
    });
}

#[test]
fn r4_g16_job17_lost_connection_retries_and_cancels_on_exhaustion() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let witness = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();
        let pem = gen_test_rsa_pem();

        // 1. Snowflake poll GET: 1 transient drop -> retry succeeds.
        let sf_get = Arc::new(AtomicUsize::new(0));
        let sf_get_c = Arc::clone(&sf_get);
        let (port, _cap, srv) = spawn_raw_mock(move |_seq, method, target, _h, _b| {
            if method == "POST" && target.starts_with("/api/v2/statements?") {
                return Some((202, vec![("content-type".into(), "application/json".into())], br#"{"statementHandle":"h-1"}"#.to_vec()));
            }
            if method == "GET" && target == "/api/v2/statements/h-1" {
                return if sf_get_c.fetch_add(1, Ordering::SeqCst) == 0 {
                    None
                } else {
                    Some((200, vec![("content-type".into(), "application/json".into())], br#"{"resultSetMetaData":{"rowType":[{"name":"X","type":"fixed","scale":0}],"partitionInfo":[{},{}]},"data":[["1"]]}"#.to_vec()))
                };
            }
            if method == "GET" && target == "/api/v2/statements/h-1?partition=1" {
                // Partition GET drops once then succeeds.
                return if sf_get_c.fetch_add(1, Ordering::SeqCst) == 2 {
                    None
                } else {
                    Some((200, vec![("content-type".into(), "application/json".into())], br#"{"data":[["2"]]}"#.to_vec()))
                };
            }
            Some((404, vec![], b"{}".to_vec()))
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://kfaccount.snowflakecomputing.com".into(), format!("http://127.0.0.1:{port}"));
        let sf_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "SNOWFLAKE_KEYPAIR".into(),
            creds: json!({ "account": "kfaccount", "username": "kf_user", "privateKey": pem, "database": "DB1", "warehouse": "WH1", "schema": "PUBLIC" }),
        };
        let out = execute(&ConnectorContext {
            component_id: "snowflake.snowflake-query",
            version: 6,
            inputs: &json!({ "query": "SELECT 1 AS X" }),
            raw_inputs: &json!({ "query": "SELECT 1 AS X" }),
            connection: Some(&sf_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j17-sf-drop-ok",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        }).await.expect("SF transient poll+partition drops must retry and succeed");
        srv.abort();
        assert_eq!(out["rows"], json!([{ "X": 1 }, { "X": 2 }]));
        assert_eq!(sf_get.load(Ordering::SeqCst), 4);

        // 2. Snowflake poll GET: persistent drops on INSERT -> 4 attempts, /cancel, repeat_unsafe=true.
        let sf_drop = Arc::new(AtomicUsize::new(0));
        let sf_drop_c = Arc::clone(&sf_drop);
        let (port, cap, srv) = spawn_raw_mock(move |_seq, method, target, _h, _b| {
            if method == "POST" && target.starts_with("/api/v2/statements?") {
                return Some((202, vec![("content-type".into(), "application/json".into())], br#"{"statementHandle":"h-lost"}"#.to_vec()));
            }
            if method == "GET" && target == "/api/v2/statements/h-lost" {
                sf_drop_c.fetch_add(1, Ordering::SeqCst);
                return None;
            }
            if method == "POST" && target == "/api/v2/statements/h-lost/cancel" {
                return Some((200, vec![("content-type".into(), "application/json".into())], b"{}".to_vec()));
            }
            Some((404, vec![], b"{}".to_vec()))
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://kfaccount.snowflakecomputing.com".into(), format!("http://127.0.0.1:{port}"));
        let err = execute(&ConnectorContext {
            component_id: "snowflake.snowflake-query",
            version: 6,
            inputs: &json!({ "query": "INSERT INTO t VALUES (1)" }),
            raw_inputs: &json!({ "query": "INSERT INTO t VALUES (1)" }),
            connection: Some(&sf_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j17-sf-drop-fail",
            vertex_id: "v2",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        }).await.expect_err("SF persistent drop must fail");
        srv.abort();
        assert_eq!(sf_drop.load(Ordering::SeqCst), 4);
        assert_eq!(err.code, "CONNECTOR_NETWORK_ERROR");
        assert!(err.repeat_unsafe);
        assert!(err.message.contains("may have been carried out"), "got: {}", err.message);
        assert!(cap.lock().unwrap().iter().any(|(m, t, _, _)| m == "POST" && t == "/api/v2/statements/h-lost/cancel"));

        // 3. Databricks poll + external link (zero Authorization) + chunk GET transient drops -> succeed.
        let db_counts = Arc::new(Mutex::new([0usize; 3]));
        let db_counts_c = Arc::clone(&db_counts);
        let (ext_port, ext_cap, ext_srv) = spawn_raw_mock(move |_seq, method, target, _h, _b| {
            if method == "GET" && target == "/chunk0" {
                let mut g = db_counts_c.lock().unwrap();
                let n = g[1];
                g[1] += 1;
                return if n == 0 {
                    None
                } else {
                    Some((200, vec![("content-type".into(), "application/json".into())], br#"[["10"]]"#.to_vec()))
                };
            }
            Some((404, vec![], b"{}".to_vec()))
        }).await;
        let db_counts_c2 = Arc::clone(&db_counts);
        let (port, _cap, srv) = spawn_raw_mock(move |_seq, method, target, _h, _b| {
            if method == "POST" && target == "/api/2.0/sql/statements" {
                return Some((200, vec![("content-type".into(), "application/json".into())], br#"{"statement_id":"st-1","status":{"state":"RUNNING"}}"#.to_vec()));
            }
            if method == "GET" && target == "/api/2.0/sql/statements/st-1" {
                let mut g = db_counts_c2.lock().unwrap();
                let n = g[0];
                g[0] += 1;
                return if n == 0 {
                    None
                } else {
                    let body = json!({
                        "statement_id": "st-1",
                        "status": { "state": "SUCCEEDED" },
                        "manifest": { "schema": { "columns": [{ "name": "V", "type_name": "INT", "position": 0 }] } },
                        "result": { "external_links": [{ "external_link": format!("https://storage.example.test:{ext_port}/chunk0"), "next_chunk_index": 1 }] }
                    });
                    Some((200, vec![("content-type".into(), "application/json".into())], serde_json::to_vec(&body).unwrap()))
                };
            }
            if method == "GET" && target == "/api/2.0/sql/statements/st-1/result/chunks/1" {
                let mut g = db_counts_c2.lock().unwrap();
                let n = g[2];
                g[2] += 1;
                return if n == 0 {
                    None
                } else {
                    Some((200, vec![("content-type".into(), "application/json".into())], br#"{"data_array":[["20"]]}"#.to_vec()))
                };
            }
            Some((404, vec![], b"{}".to_vec()))
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://dbc-a.cloud.databricks.com".into(), format!("http://127.0.0.1:{port}"));
        opts.test_origin_rewrites.insert(format!("https://storage.example.test:{ext_port}"), format!("http://127.0.0.1:{ext_port}"));
        let db_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "DATABRICKS_PAT".into(),
            creds: json!({ "host": "dbc-a.cloud.databricks.com", "token": "dapi_secret_tok", "httpPath": "/sql/1.0/warehouses/w1" }),
        };
        let out = execute(&ConnectorContext {
            component_id: "databricks.databricks-query",
            version: 7,
            inputs: &json!({ "query": "SELECT 1 AS V" }),
            raw_inputs: &json!({ "query": "SELECT 1 AS V" }),
            connection: Some(&db_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j17-db-drop-ok",
            vertex_id: "v3",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        }).await.expect("DB transient drops must retry and succeed");
        srv.abort();
        ext_srv.abort();
        assert_eq!(out["rows"], json!([{ "V": 10 }, { "V": 20 }]));
        assert_eq!(*db_counts.lock().unwrap(), [2, 2, 2]);
        for (_, _, hdrs, _) in ext_cap.lock().unwrap().iter() {
            assert!(!hdrs.iter().any(|(k, _)| k == "authorization"), "external link must have ZERO Authorization header");
        }

        // 4. Databricks poll persistent drop on INSERT -> 4 attempts, /cancel, repeat_unsafe=true.
        let db_drop = Arc::new(AtomicUsize::new(0));
        let db_drop_c = Arc::clone(&db_drop);
        let (port, cap, srv) = spawn_raw_mock(move |_seq, method, target, _h, _b| {
            if method == "POST" && target == "/api/2.0/sql/statements" {
                return Some((200, vec![("content-type".into(), "application/json".into())], br#"{"statement_id":"st-lost","status":{"state":"RUNNING"}}"#.to_vec()));
            }
            if method == "GET" && target == "/api/2.0/sql/statements/st-lost" {
                db_drop_c.fetch_add(1, Ordering::SeqCst);
                return None;
            }
            if method == "POST" && target == "/api/2.0/sql/statements/st-lost/cancel" {
                return Some((200, vec![("content-type".into(), "application/json".into())], b"{}".to_vec()));
            }
            Some((404, vec![], b"{}".to_vec()))
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://dbc-a.cloud.databricks.com".into(), format!("http://127.0.0.1:{port}"));
        let err = execute(&ConnectorContext {
            component_id: "databricks.databricks-query",
            version: 7,
            inputs: &json!({ "query": "INSERT INTO t VALUES (1)" }),
            raw_inputs: &json!({ "query": "INSERT INTO t VALUES (1)" }),
            connection: Some(&db_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j17-db-drop-fail",
            vertex_id: "v4",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        }).await.expect_err("DB persistent drop must fail");
        srv.abort();
        assert_eq!(db_drop.load(Ordering::SeqCst), 4);
        assert_eq!(err.code, "CONNECTOR_NETWORK_ERROR");
        assert!(err.repeat_unsafe);
        assert!(err.message.contains("may have been carried out"), "got: {}", err.message);
        assert!(cap.lock().unwrap().iter().any(|(m, t, _, _)| m == "POST" && t == "/api/2.0/sql/statements/st-lost/cancel"));

        // 5. BigQuery poll GET: 1 transient drop -> succeeds; 4 drops on INSERT -> /cancel + repeat_unsafe.
        let bq_drop = Arc::new(AtomicUsize::new(0));
        let bq_drop_c = Arc::clone(&bq_drop);
        let (port, _cap, srv) = spawn_raw_mock(move |_seq, method, target, _h, _b| {
            if method == "POST" && target == "/token" {
                return Some((200, vec![("content-type".into(), "application/json".into())], br#"{"access_token":"bq_tok","expires_in":3600,"token_type":"Bearer"}"#.to_vec()));
            }
            if method == "POST" && target.contains("/jobs?") {
                return Some((200, vec![("content-type".into(), "application/json".into())], br#"{"jobReference":{"projectId":"kf-test-proj","jobId":"j-1","location":"US"},"status":{"state":"RUNNING"}}"#.to_vec()));
            }
            if method == "GET" && target.contains("/queries/") {
                return if bq_drop_c.fetch_add(1, Ordering::SeqCst) == 0 {
                    None
                } else {
                    Some((200, vec![("content-type".into(), "application/json".into())], br#"{"jobComplete":true,"schema":{"fields":[{"name":"N","type":"INT64"}]},"rows":[{"f":[{"v":"5"}]}],"totalRows":"1"}"#.to_vec()))
                };
            }
            Some((404, vec![], b"{}".to_vec()))
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://oauth2.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        opts.test_origin_rewrites.insert("https://bigquery.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        let bq_conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "GOOGLE_SERVICE_ACCOUNT".into(),
            creds: json!({ "projectId": "kf-test-proj", "serviceAccountJson": gen_test_bq_sa_json() }),
        };
        let out = execute(&ConnectorContext {
            component_id: "bigquery.bigquery-query",
            version: 5,
            inputs: &json!({ "query": "SELECT 5 AS N" }),
            raw_inputs: &json!({ "query": "SELECT 5 AS N" }),
            connection: Some(&bq_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j17-bq-drop-ok",
            vertex_id: "v5",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        }).await.expect("BQ transient poll drop must retry and succeed");
        srv.abort();
        assert_eq!(out["rows"], json!([{ "N": 5 }]));
        assert_eq!(bq_drop.load(Ordering::SeqCst), 2);

        let bq_drop2 = Arc::new(AtomicUsize::new(0));
        let bq_drop2_c = Arc::clone(&bq_drop2);
        let (port, cap, srv) = spawn_raw_mock(move |_seq, method, target, _h, _b| {
            if method == "POST" && target == "/token" {
                return Some((200, vec![("content-type".into(), "application/json".into())], br#"{"access_token":"bq_tok","expires_in":3600,"token_type":"Bearer"}"#.to_vec()));
            }
            if method == "POST" && target.contains("/jobs?") {
                return Some((200, vec![("content-type".into(), "application/json".into())], br#"{"jobReference":{"projectId":"kf-test-proj","jobId":"j-lost","location":"US"},"status":{"state":"RUNNING"}}"#.to_vec()));
            }
            if method == "GET" && target.contains("/queries/") {
                bq_drop2_c.fetch_add(1, Ordering::SeqCst);
                return None;
            }
            if method == "POST" && target.contains("/cancel?") {
                return Some((200, vec![("content-type".into(), "application/json".into())], b"{}".to_vec()));
            }
            Some((404, vec![], b"{}".to_vec()))
        }).await;
        let mut opts = HttpGuardOptions { timeout: Duration::from_secs(5), test_block_unrewritten_origins: true, ..Default::default() };
        opts.test_origin_rewrites.insert("https://oauth2.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        opts.test_origin_rewrites.insert("https://bigquery.googleapis.com".into(), format!("http://127.0.0.1:{port}"));
        let err = execute(&ConnectorContext {
            component_id: "bigquery.bigquery-query",
            version: 5,
            inputs: &json!({ "query": "INSERT INTO ds.t VALUES (1)" }),
            raw_inputs: &json!({ "query": "INSERT INTO ds.t VALUES (1)" }),
            connection: Some(&bq_conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "j17-bq-drop-fail",
            vertex_id: "v6",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        }).await.expect_err("BQ persistent poll drop must fail");
        srv.abort();
        assert_eq!(bq_drop2.load(Ordering::SeqCst), 4);
        assert_eq!(err.code, "CONNECTOR_NETWORK_ERROR");
        assert!(err.repeat_unsafe);
        assert!(err.message.contains("may have been carried out"), "got: {}", err.message);
        assert!(cap.lock().unwrap().iter().any(|(m, t, _, _)| m == "POST" && t.contains("/cancel?")));
    });
}

#[test]
fn r4_g16_job17_snowflake_gzip_oversized_capped_by_guarded_fetch_limit() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write as _;

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&vec![b'A'; 128 * 1024]).unwrap();
    let gz_big = enc.finish().unwrap();

    let resp_big = GuardedResponse {
        status: 200,
        headers: std::collections::HashMap::new(),
        body: bytes::Bytes::from(gz_big),
        body_lease: None,
        effect: kf_engine::http_guard::HttpEffect::Read,
        redirects_followed: 0,
        dns_lookups: 0,
        final_url: "https://kfaccount.snowflakecomputing.com/api/v2/statements/h".into(),
        truncated: false,
    };
    let err = decode_sf_body(&resp_big, 64 * 1024).expect_err("large gzip must be rejected");
    assert_eq!(err.code, "CONNECTOR_API_ERROR");
    assert!(err.message.contains("exceeded"), "got: {}", err.message);

    let mut enc_ok = GzEncoder::new(Vec::new(), Compression::default());
    enc_ok.write_all(br#"{"data":[["ok"]]}"#).unwrap();
    let gz_ok = enc_ok.finish().unwrap();
    let resp_ok = GuardedResponse {
        status: 200,
        headers: std::collections::HashMap::new(),
        body: bytes::Bytes::from(gz_ok),
        body_lease: None,
        effect: kf_engine::http_guard::HttpEffect::Read,
        redirects_followed: 0,
        dns_lookups: 0,
        final_url: "https://kfaccount.snowflakecomputing.com/api/v2/statements/h".into(),
        truncated: false,
    };
    assert_eq!(decode_sf_body(&resp_ok, 64 * 1024).unwrap(), br#"{"data":[["ok"]]}"#);
}

#[test]
#[allow(clippy::approx_constant)]
fn r4_g16_job17_snowflake_and_databricks_value_parity() {
    // Expected outputs match offline `tools/check-g16-values.mjs` against real `snowflake-sdk`
    // `column.js` and `@databricks/sql` (`convertThriftValue` + `readDecimal` + `readBigints`).
    let sf_cases: Vec<(&str, i64, Value, Value)> = vec![
        ("date", 0, json!("19723"), json!("2024-01-01")),
        ("date", 0, json!("0"), json!("1970-01-01")),
        ("date", 0, json!("-1"), json!("1969-12-31")),
        ("time", 0, json!("45296"), json!("12:34:56")),
        ("time", 3, json!("45296.123"), json!("12:34:56")),
        ("time", 9, json!("45296.123456789"), json!("12:34:56")),
        ("timestamp_ntz", 9, json!("1704067200.123456789"), json!("2024-01-01 00:00:00.123")),
        ("timestamp_ntz", 3, json!("1704067200.123"), json!("2024-01-01 00:00:00.123")),
        ("timestamp_ntz", 0, json!("1704067200"), json!("2024-01-01 00:00:00.000")),
        ("timestamp_ntz", 3, json!("-0.100"), json!("1969-12-31 23:59:59.900")),
        ("timestamp_ltz", 9, json!("1704067200.123456789"), json!("2024-01-01 00:00:00.123 +0000")),
        ("timestamp_tz", 9, json!("1704067200.123456789 1920"), json!("2024-01-01 08:00:00.123 +0800")),
        ("timestamp_tz", 3, json!("1704067200.500 960"), json!("2023-12-31 16:00:00.500 -0800")),
        ("fixed", 0, json!("42"), json!(42)),
        ("fixed", 0, json!("-9007199254740991"), json!(-9007199254740991i64)),
        // Intentional divergence from Node column.js (which rounds to 9007199254740992): preserve exact string.
        ("fixed", 0, json!("9007199254740993"), json!("9007199254740993")),
        ("fixed", 2, json!("123.45"), json!(123.45)),
        ("fixed", 2, json!("123.00"), json!(123)),
        ("real", 0, json!("3.14"), json!(3.14)),
        ("real", 0, json!("3.0"), json!(3)),
        ("real", 0, json!("-0.0"), json!(0)),
        ("real", 0, json!("NaN"), Value::Null),
        ("real", 0, json!("inf"), Value::Null),
        ("real", 0, json!("-inf"), Value::Null),
        ("real", 0, json!("Infinity"), Value::Null),
        ("boolean", 0, json!("true"), json!(true)),
        ("boolean", 0, json!("false"), json!(false)),
        ("boolean", 0, json!("1"), json!(true)),
        ("boolean", 0, json!("0"), json!(false)),
        ("variant", 0, json!("{\"a\":1}"), json!({ "a": 1 })),
        ("object", 0, json!("{\"k\":\"v\"}"), json!({ "k": "v" })),
        ("array", 0, json!("[1,2]"), json!([1, 2])),
        ("binary", 0, json!("48656C6C6F"), json!({ "type": "Buffer", "data": [72, 101, 108, 108, 111] })),
        ("text", 0, json!("hello"), json!("hello")),
        ("text", 0, Value::Null, Value::Null),
    ];
    for (ctype, scale, raw, exp) in sf_cases {
        let got = convert_sf_cell(&json!({ "type": ctype, "scale": scale }), &raw);
        assert_eq!(got, exp, "SF {ctype}(scale={scale}) raw={raw}");
    }

    // Custom session TIME_OUTPUT_FORMAT with FF3 via SfFormatParams::from_response.
    let custom_params = SfFormatParams::from_response(&json!({
        "parameters": [
            { "name": "TIME_OUTPUT_FORMAT", "value": "HH24:MI:SS.FF3" },
            { "name": "DATE_OUTPUT_FORMAT", "value": "YYYY/MM/DD" }
        ]
    }));
    assert_eq!(
        convert_sf_cell_with_params(&json!({ "type": "time", "scale": 3 }), &json!("45296.123"), &custom_params),
        json!("12:34:56.123")
    );
    assert_eq!(
        convert_sf_cell_with_params(&json!({ "type": "date", "scale": 0 }), &json!("19723"), &custom_params),
        json!("2024/01/01")
    );

    let db_cases: Vec<(&str, Value, Value)> = vec![
        ("BOOLEAN", json!("true"), json!(true)),
        ("BOOLEAN", json!("false"), json!(false)),
        ("TINYINT", json!("7"), json!(7)),
        ("BYTE", json!("7"), json!(7)),
        ("SMALLINT", json!("-12"), json!(-12)),
        ("SHORT", json!("-12"), json!(-12)),
        ("INT", json!("42"), json!(42)),
        ("BIGINT", json!("9007199254740991"), json!(9007199254740991i64)),
        ("LONG", json!("9007199254740993"), json!("9007199254740993")),
        ("BIGINT", json!(9007199254740993u64), json!("9007199254740993")),
        ("FLOAT", json!("1.5"), json!(1.5)),
        ("DOUBLE", json!("1.0"), json!(1)),
        ("DOUBLE", json!("-0.0"), json!(0)),
        ("FLOAT", json!("NaN"), Value::Null),
        ("DOUBLE", json!("Infinity"), Value::Null),
        ("DOUBLE", json!("-Infinity"), Value::Null),
        ("DECIMAL", json!("123.45"), json!(123.45)),
        ("DECIMAL", json!("123.00"), json!(123)),
        ("DECIMAL", json!("123456789012345"), json!(123456789012345i64)),
        ("DECIMAL", json!("1234567890123456"), json!(1234567890123456i64)),
        ("DECIMAL", json!("10000000000000000"), json!(10000000000000000i64)),
        ("DECIMAL", json!("9007199254740991.00"), json!(9007199254740991i64)),
        ("DECIMAL", json!("-0.000123456789012345"), json!(-0.000123456789012345f64)),
        ("DECIMAL", json!("12345678901234567890"), json!("12345678901234567890")),
        ("DATE", json!("2024-01-01"), json!("2024-01-01")),
        ("TIMESTAMP", json!("2024-01-01 12:34:56.789"), json!("2024-01-01 12:34:56.789")),
        ("BINARY", json!("SGVsbG8="), json!({ "type": "Buffer", "data": [72, 101, 108, 108, 111] })),
        ("ARRAY", json!("[1,2]"), json!([1, 2])),
        ("MAP", json!("{\"a\":1}"), json!({ "a": 1 })),
        ("STRUCT", json!("{\"x\":true,\"n\":9007199254740993}"), json!({ "x": true, "n": "9007199254740993" })),
        ("INTERVAL", json!("1-2"), json!("1-2")),
        ("STRING", json!("hello"), json!("hello")),
        ("STRING", Value::Null, Value::Null),
    ];
    for (tn, raw, exp) in db_cases {
        let got = convert_db_cell(tn, &raw);
        assert_eq!(got, exp, "DB {tn} raw={raw}");
    }
}
