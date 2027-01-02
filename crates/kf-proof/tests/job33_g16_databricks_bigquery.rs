//! Job 33.5 & Job 33.7 proof tests:
//! - Databricks `EXTERNAL_LINKS` pagination via `external_links[].next_chunk_index`,
//!   manifest row-count / truncation / chunk-count verification, and cycle protection.
//! - BigQuery `TIMESTAMP` microsecond formatting matching `@google-cloud/precise-date`,
//!   and `insertErrors` without a valid row index failing cleanly.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_engine::connectors::registry::{execute, ConnectorContext};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};
use tokio::net::TcpListener;

async fn spawn_mock(
    handler: impl Fn(&str, &str, usize) -> (u16, Vec<(String, String)>, String)
        + Send
        + Sync
        + 'static,
) -> (String, Arc<Mutex<Vec<(String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_c = Arc::clone(&log);
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let log_c = Arc::clone(&log_c);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: Request<hyper::body::Incoming>| {
                            let log_c = Arc::clone(&log_c);
                            let handler = Arc::clone(&handler);
                            async move {
                                let method = req.method().to_string();
                                let path = req
                                    .uri()
                                    .path_and_query()
                                    .map(|p| p.as_str().to_string())
                                    .unwrap_or_else(|| "/".to_string());
                                let _ = req.into_body().collect().await;
                                let idx = {
                                    let mut g = log_c.lock().unwrap();
                                    let i = g.len();
                                    g.push((method.clone(), path.clone()));
                                    i
                                };
                                let (st, hdrs, body) = handler(&method, &path, idx);
                                let mut b =
                                    Response::builder().status(StatusCode::from_u16(st).unwrap());
                                for (k, v) in hdrs {
                                    b = b.header(k, v);
                                }
                                Ok::<_, hyper::Error>(b.body(Full::new(Bytes::from(body))).unwrap())
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    (format!("http://{addr}"), log)
}

fn json_resp(status: u16, v: Value) -> (u16, Vec<(String, String)>, String) {
    (
        status,
        vec![("content-type".into(), "application/json".into())],
        v.to_string(),
    )
}

fn databricks_creds() -> ResolvedConnectorCreds {
    ResolvedConnectorCreds {
        auth_type: "DATABRICKS_PAT".into(),
        vendor: Some("databricks".into()),
        creds: json!({
            "host": "dbc-test.cloud.databricks.com",
            "token": "dapi_invented_pat",
            "httpPath": "/sql/1.0/warehouses/wh-1"
        }),
    }
}

fn bq_creds() -> ResolvedConnectorCreds {
    let pem = kf_proof::wire_signatures::expand_test_rsa_placeholder("$TEST_RSA_PRIVATE_KEY_PEM");
    let sa = json!({
        "type": "service_account",
        "project_id": "proj-1",
        "client_email": "sa@proj-1.iam.gserviceaccount.com",
        "private_key": pem
    })
    .to_string();
    ResolvedConnectorCreds {
        auth_type: "GOOGLE_SERVICE_ACCOUNT".into(),
        vendor: Some("bigquery".into()),
        creds: json!({
            "projectId": "proj-1",
            "serviceAccountJson": sa
        }),
    }
}

async fn run_db_query(
    inputs: Value,
    api_base: &str,
    ext_base: &str,
) -> Result<Value, kf_engine::connectors::helpers::ConnectorError> {
    let conn = databricks_creds();
    let mut rewrites = HashMap::new();
    rewrites.insert("https://dbc-test.cloud.databricks.com".into(), api_base.to_string());
    rewrites.insert("https://storage.example.test".into(), ext_base.to_string());
    let http_opts = HttpGuardOptions {
        allow_private_ips: true,
        test_origin_rewrites: rewrites,
        ..Default::default()
    };
    let witness = EffectWitness::default();
    let clock = || "2026-01-01T00:00:00.000Z".to_string();
    let ctx = ConnectorContext {
        component_id: "databricks.databricks-query",
        version: 4,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn),
        http_opts: &http_opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock,
        flow_run_id: "run-db-j33",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    };
    execute(&ctx).await
}

async fn run_bq(
    component_id: &str,
    version: u64,
    inputs: Value,
    base: &str,
) -> Result<Value, kf_engine::connectors::helpers::ConnectorError> {
    let conn = bq_creds();
    let mut rewrites = HashMap::new();
    rewrites.insert("https://oauth2.googleapis.com".into(), base.to_string());
    rewrites.insert("https://bigquery.googleapis.com".into(), base.to_string());
    let http_opts = HttpGuardOptions {
        allow_private_ips: true,
        test_origin_rewrites: rewrites,
        ..Default::default()
    };
    let witness = EffectWitness::default();
    let clock = || "2026-01-01T00:00:00.000Z".to_string();
    let ctx = ConnectorContext {
        component_id,
        version,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn),
        http_opts: &http_opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock,
        flow_run_id: "run-bq-j33",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    };
    execute(&ctx).await
}

#[tokio::test]
async fn databricks_external_links_paginates_nested_next_chunk_index() {
    let (ext_base, _) = spawn_mock(|_, path, _| match path {
        "/chunk-0" => json_resp(200, json!([["1"], ["2"]])),
        "/chunk-1" => json_resp(200, json!([["3"], ["4"]])),
        "/chunk-2" => json_resp(200, json!([["5"]])),
        _ => json_resp(404, json!({})),
    })
    .await;

    let (api_base, _) = spawn_mock(|method, path, _| {
        if method == "POST" && path == "/api/2.0/sql/statements" {
            json_resp(
                200,
                json!({
                    "statement_id": "st-3chunk",
                    "status": { "state": "SUCCEEDED" },
                    "manifest": {
                        "total_row_count": 5,
                        "total_chunk_count": 3,
                        "truncated": false,
                        "schema": { "columns": [{ "name": "n", "type_name": "INT", "position": 0 }] }
                    },
                    "result": {
                        "chunk_index": 0,
                        "external_links": [{
                            "chunk_index": 0,
                            "external_link": "https://storage.example.test/chunk-0",
                            "next_chunk_index": 1
                        }]
                    }
                }),
            )
        } else if path == "/api/2.0/sql/statements/st-3chunk/result/chunks/1" {
            json_resp(
                200,
                json!({
                    "chunk_index": 1,
                    "external_links": [{
                        "chunk_index": 1,
                        "external_link": "https://storage.example.test/chunk-1",
                        "next_chunk_index": 2
                    }]
                }),
            )
        } else if path == "/api/2.0/sql/statements/st-3chunk/result/chunks/2" {
            json_resp(
                200,
                json!({
                    "chunk_index": 2,
                    "external_links": [{
                        "chunk_index": 2,
                        "external_link": "https://storage.example.test/chunk-2"
                    }]
                }),
            )
        } else {
            json_resp(404, json!({}))
        }
    })
    .await;

    let out = run_db_query(
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "query": "SELECT n FROM t",
            "maxRows": 10
        }),
        &api_base,
        &ext_base,
    )
    .await
    .expect("3-chunk external_links query");
    assert_eq!(
        out["rows"],
        json!([{ "n": 1 }, { "n": 2 }, { "n": 3 }, { "n": 4 }, { "n": 5 }])
    );
}

#[tokio::test]
async fn databricks_manifest_checks_and_cycle_guard() {
    let (ext_base, _) = spawn_mock(|_, path, _| match path {
        "/two" => json_resp(200, json!([["1"], ["2"]])),
        "/three" => json_resp(200, json!([["1"], ["2"], ["3"]])),
        _ => json_resp(404, json!({})),
    })
    .await;

    // 1. Cut result: manifest total_row_count=5, only 2 rows returned.
    let (api_cut, _) = spawn_mock(|_, _, _| {
        json_resp(
            200,
            json!({
                "statement_id": "st-cut",
                "status": { "state": "SUCCEEDED" },
                "manifest": {
                    "total_row_count": 5,
                    "truncated": false,
                    "schema": { "columns": [{ "name": "n", "type_name": "INT", "position": 0 }] }
                },
                "result": {
                    "external_links": [{ "external_link": "https://storage.example.test/two" }]
                }
            }),
        )
    })
    .await;
    let err = run_db_query(
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "query": "SELECT n FROM t",
            "maxRows": 10
        }),
        &api_cut,
        &ext_base,
    )
    .await
    .expect_err("cut result must fail");
    assert_eq!(err.code, "CONNECTOR_API_ERROR");
    assert!(err.message.contains("cut short"), "unexpected: {}", err.message);

    // 2. Server-truncated with 2 rows when maxRows=10.
    let (api_trunc, _) = spawn_mock(|_, _, _| {
        json_resp(
            200,
            json!({
                "statement_id": "st-trunc",
                "status": { "state": "SUCCEEDED" },
                "manifest": {
                    "total_row_count": 2,
                    "truncated": true,
                    "schema": { "columns": [{ "name": "n", "type_name": "INT", "position": 0 }] }
                },
                "result": {
                    "external_links": [{ "external_link": "https://storage.example.test/two" }]
                }
            }),
        )
    })
    .await;
    let err = run_db_query(
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "query": "SELECT n FROM t",
            "maxRows": 10
        }),
        &api_trunc,
        &ext_base,
    )
    .await
    .expect_err("server-truncated result must fail");
    assert_eq!(err.code, "CONNECTOR_API_ERROR");
    assert!(err.message.contains("truncated"), "unexpected: {}", err.message);

    // 3. Caller maxRows cap: total=10, truncated=true, maxRows=3, 3 rows returned -> OK.
    let (api_cap, _) = spawn_mock(|_, _, _| {
        json_resp(
            200,
            json!({
                "statement_id": "st-cap",
                "status": { "state": "SUCCEEDED" },
                "manifest": {
                    "total_row_count": 10,
                    "truncated": true,
                    "schema": { "columns": [{ "name": "n", "type_name": "INT", "position": 0 }] }
                },
                "result": {
                    "external_links": [{ "external_link": "https://storage.example.test/three" }]
                }
            }),
        )
    })
    .await;
    let ok = run_db_query(
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "query": "SELECT n FROM t",
            "maxRows": 3
        }),
        &api_cap,
        &ext_base,
    )
    .await
    .expect("caller maxRows cap should succeed");
    assert_eq!(ok["rows"].as_array().unwrap().len(), 3);

    // 4. Cycle guard: next_chunk_index repeats 0 -> clean error, no infinite loop.
    let (api_cyc, _) = spawn_mock(|_, _, _| {
        json_resp(
            200,
            json!({
                "statement_id": "st-cyc",
                "status": { "state": "SUCCEEDED" },
                "manifest": {
                    "schema": { "columns": [{ "name": "n", "type_name": "INT", "position": 0 }] }
                },
                "result": {
                    "chunk_index": 0,
                    "external_links": [{
                        "chunk_index": 0,
                        "external_link": "https://storage.example.test/two",
                        "next_chunk_index": 0
                    }]
                }
            }),
        )
    })
    .await;
    let err = run_db_query(
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "query": "SELECT n FROM t",
            "maxRows": 10
        }),
        &api_cyc,
        &ext_base,
    )
    .await
    .expect_err("repeated next_chunk_index must fail");
    assert_eq!(err.code, "CONNECTOR_API_ERROR");
}

#[tokio::test]
async fn bigquery_timestamp_preserves_microseconds_and_negative_epochs() {
    let (base, _) = spawn_mock(|method, path, _| {
        if path.starts_with("/token") {
            json_resp(200, json!({ "access_token": "tok", "expires_in": 3600 }))
        } else if method == "POST" && path.contains("/jobs") {
            json_resp(
                200,
                json!({
                    "jobReference": { "projectId": "proj-1", "jobId": "job-1", "location": "US" },
                    "status": { "state": "DONE" }
                }),
            )
        } else if method == "GET" && path.contains("/queries/") {
            json_resp(
                200,
                json!({
                    "jobComplete": true,
                    "totalRows": "4",
                    "schema": {
                        "fields": [
                            { "name": "whole_ms", "type": "TIMESTAMP" },
                            { "name": "micros", "type": "TIMESTAMP" },
                            { "name": "one_us", "type": "TIMESTAMP" },
                            { "name": "neg", "type": "TIMESTAMP" }
                        ]
                    },
                    "rows": [
                        {
                            "f": [
                                { "v": "1735689600123000" },
                                { "v": "1735689600123456" },
                                { "v": "1735689600000001" },
                                { "v": "-1000001" }
                            ]
                        }
                    ]
                }),
            )
        } else if method == "GET" && path.contains("/jobs/") {
            json_resp(
                200,
                json!({
                    "jobReference": { "projectId": "proj-1", "jobId": "job-1", "location": "US" },
                    "status": { "state": "DONE" }
                }),
            )
        } else {
            json_resp(404, json!({}))
        }
    })
    .await;

    let out = run_bq(
        "bigquery.bigquery-query",
        5,
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "query": "SELECT 1"
        }),
        &base,
    )
    .await
    .expect("bigquery timestamp query");
    let row = &out["rows"][0];
    assert_eq!(row["whole_ms"]["value"], "2025-01-01T00:00:00.123Z");
    assert_eq!(row["micros"]["value"], "2025-01-01T00:00:00.123456000Z");
    assert_eq!(row["one_us"]["value"], "2025-01-01T00:00:00.000001000Z");
    assert_eq!(row["neg"]["value"], "1969-12-31T23:59:58.999999000Z");
}

#[tokio::test]
async fn bigquery_insert_errors_without_valid_index_fails_immediately() {
    for insert_err in [
        json!({ "errors": [{ "reason": "invalid", "message": "bad row" }] }),
        json!({ "index": 99, "errors": [{ "reason": "invalid", "message": "oob" }] }),
    ] {
        let ie = insert_err.clone();
        let (base, log) = spawn_mock(move |_, path, _| {
            if path.starts_with("/token") {
                json_resp(200, json!({ "access_token": "tok", "expires_in": 3600 }))
            } else {
                json_resp(
                    200,
                    json!({
                        "kind": "bigquery#tableDataInsertAllResponse",
                        "insertErrors": [ie.clone()]
                    }),
                )
            }
        })
        .await;
        let err = run_bq(
            "bigquery.bigquery-insert-rows",
            2,
            json!({
                "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
                "dataset": "ds",
                "table": "tbl",
                "rows": [{ "a": 1 }]
            }),
            &base,
        )
        .await
        .expect_err("unindexed/oob insertErrors must fail");
        assert_eq!(err.code, "CONNECTOR_API_ERROR");
        assert!(!err.retryable);
        let ve: Value =
            serde_json::from_str(err.vendor_error.as_deref().unwrap()).expect("vendor_error json");
        assert_eq!(ve[0]["row"], Value::Null);
        let insert_calls = log
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, p)| p.contains("/insertAll"))
            .count();
        assert_eq!(insert_calls, 1, "must not retry unindexed insertErrors");
    }
}
