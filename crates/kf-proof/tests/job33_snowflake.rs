//! Job 33.8: a list of rows for one statement, and times in the time zone of the Snowflake user.

use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt as _, Full};
use hyper::{body::Bytes, server::conn::http1, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use kf_engine::connectors::helpers::ConnectorError;
use kf_engine::connectors::registry::{execute, ConnectorContext};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};

/// Runs one Snowflake query step against `answer(statement, number)`, and gives its result and the statements that arrived.
async fn query(inputs: Value, answer: fn(&Value, usize) -> (u16, Value)) -> (Result<Value, ConnectorError>, Vec<Value>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let statements = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&statements);
    let server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let seen = Arc::clone(&seen);
            tokio::spawn(http1::Builder::new().serve_connection(
                TokioIo::new(stream),
                service_fn(move |req: Request<hyper::body::Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        let body: Value = serde_json::from_slice(&req.into_body().collect().await.unwrap().to_bytes()).unwrap();
                        let number = {
                            let mut seen = seen.lock().unwrap();
                            seen.push(body.clone());
                            seen.len()
                        };
                        let (status, reply) = answer(&body, number);
                        Ok::<_, hyper::Error>(Response::builder().status(status).header("content-type", "application/json").body(Full::new(Bytes::from(reply.to_string()))).unwrap())
                    }
                }),
            ));
        }
    });
    let connection = ResolvedConnectorCreds {
        auth_type: "SNOWFLAKE_KEYPAIR".into(),
        vendor: Some("snowflake".into()),
        creds: json!({"account": "myorg-acct1", "username": "U", "privateKey": kf_proof::wire_signatures::expand_test_rsa_placeholder("$TEST_RSA_PRIVATE_KEY_PEM"),
            "database": "DB", "warehouse": "WH", "schema": "PUBLIC"}),
    };
    let http_opts = HttpGuardOptions {
        allow_private_ips: true,
        test_block_unrewritten_origins: true,
        test_origin_rewrites: [("https://myorg-acct1.snowflakecomputing.com".to_string(), address)].into(),
        ..Default::default()
    };
    let result = execute(&ConnectorContext {
        component_id: "snowflake.snowflake-query",
        version: kf_engine::engine::expected_component_version("snowflake.snowflake-query").unwrap_or(1),
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&connection),
        http_opts: &http_opts,
        witness: &EffectWitness::default(),
        cancel_rx: None,
        clock: &|| "2027-01-01T10:20:30.000Z".to_string(),
        flow_run_id: "run",
        vertex_id: "v",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await;
    server.abort();
    let statements = statements.lock().unwrap().clone();
    (result, statements)
}

fn table(columns: &[(&str, &str)], rows: Value) -> Value {
    let row_type: Vec<Value> = columns.iter().map(|(name, kind)| json!({"name": name, "type": kind, "scale": 3})).collect();
    json!({"statementHandle": "h", "resultSetMetaData": {"rowType": row_type, "partitionInfo": [{}]}, "data": rows})
}

#[tokio::test]
async fn job33_an_insert_with_many_rows_is_one_statement() {
    let binds: Vec<Value> = (0..100).map(|i| json!([i, format!("name {i}")])).collect();
    let (result, sent) = query(json!({"query": "INSERT INTO t (id, name) VALUES (?, ?)", "binds": binds}), |body, _| {
        let rows = body["bindings"].as_object().unwrap().len() / 2;
        (200, table(&[("number of rows inserted", "fixed")], json!([[rows.to_string()]])))
    })
    .await;
    assert_eq!(result.unwrap()["rows"], json!([{"number of rows inserted": 100}]));
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["statement"].as_str().unwrap().matches("(?, ?)").count(), 100);
    assert_eq!(sent[0]["bindings"]["199"], json!({"type": "FIXED", "value": "99"}));
    assert_eq!(sent[0]["bindings"]["200"], json!({"type": "TEXT", "value": "name 99"}));
}

#[tokio::test]
async fn job33_other_statements_run_for_each_row_and_add_up() {
    let inputs = json!({"query": "UPDATE t SET a = ? WHERE id = ?", "binds": [[1, 10], [2, 20], [3, 30]]});
    let (result, sent) = query(inputs.clone(), |_, number| (200, table(&[("number of rows updated", "fixed")], json!([[number.to_string()]])))).await;
    assert_eq!((result.unwrap()["rows"].clone(), sent.len()), (json!([{"number of rows updated": 6}]), 3));

    let (result, sent) = query(inputs, |_, number| match number {
        3 => (422, json!({"code": "000904", "message": "invalid"})),
        _ => (200, table(&[("number of rows updated", "fixed")], json!([["1"]]))),
    })
    .await;
    let error = result.unwrap_err();
    assert!(error.message.contains("2 of 3 row(s) were already applied before row 3"), "{}", error.message);
    assert_eq!((sent.len(), error.retryable, error.repeat_unsafe), (3, false, true));
}

#[tokio::test]
async fn job33_times_are_in_the_zone_of_the_user() {
    let inputs = json!({"query": "SELECT a, b, c FROM t"});
    // One in winter and one in summer.
    let (result, sent) = query(inputs.clone(), |body, _| {
        let rows = if body["statement"] == "SHOW PARAMETERS IN SESSION" {
            return (200, table(&[("key", "text"), ("value", "text"), ("default", "text")], json!([["TIMEZONE", "America/New_York", ""], ["DATE_OUTPUT_FORMAT", "DD/MM/YYYY", ""]])));
        } else {
            json!([["1704067200.000", "1704067200.000", "19723"], ["1719792000.000", "1719792000.000", null]])
        };
        (200, table(&[("a", "timestamp_ltz"), ("b", "timestamp_ntz"), ("c", "date")], rows))
    })
    .await;
    assert_eq!(
        result.unwrap()["rows"],
        json!([
            {"a": "2023-12-31 19:00:00.000 -0500", "b": "2024-01-01 00:00:00.000", "c": "01/01/2024"},
            {"a": "2024-06-30 20:00:00.000 -0400", "b": "2024-07-01 00:00:00.000", "c": null},
        ])
    );
    assert_eq!(sent.len(), 2);

    // Without the right to ask, UTC; without a time, no question.
    let (result, _) = query(inputs.clone(), |body, _| match body["statement"].as_str() {
        Some("SHOW PARAMETERS IN SESSION") => (422, json!({"message": "no"})),
        _ => (200, table(&[("a", "timestamp_ltz")], json!([["1704067200.000"]]))),
    })
    .await;
    assert_eq!(result.unwrap()["rows"], json!([{"a": "2024-01-01 00:00:00.000 +0000"}]));
    let (result, sent) = query(inputs, |_, _| (200, table(&[("a", "text")], json!([["x"]])))).await;
    assert_eq!((result.unwrap()["rows"].clone(), sent.len()), (json!([{"a": "x"}]), 1));
}
