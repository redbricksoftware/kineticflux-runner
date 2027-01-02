//! Job 33.4 proof tests: Slack multi-channel file upload, zero-channel upload,
//! `uploadedInPart` formatting & Slack token redaction, and `EffectScope::note_write_applied()`
//! preventing `retryOnFail` from re-uploading to an already-succeeded channel.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_engine::components::r2a_steps::encode_file_handle;
use kf_engine::connectors::registry::{execute, ConnectorContext};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};
use tokio::net::TcpListener;

#[derive(Clone, Debug)]
struct CapturedReq {
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

async fn spawn_mock(
    handler: impl Fn(CapturedReq, usize) -> (u16, Vec<(String, String)>, String) + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<CapturedReq>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let reqs = Arc::new(Mutex::new(Vec::new()));
    let reqs_c = Arc::clone(&reqs);
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let reqs_c = Arc::clone(&reqs_c);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: Request<hyper::body::Incoming>| {
                            let reqs_c = Arc::clone(&reqs_c);
                            let handler = Arc::clone(&handler);
                            async move {
                                let path = req
                                    .uri()
                                    .path_and_query()
                                    .map(|p| p.as_str().to_string())
                                    .unwrap_or_else(|| "/".to_string());
                                let mut headers = HashMap::new();
                                for (k, v) in req.headers() {
                                    headers.insert(
                                        k.as_str().to_ascii_lowercase(),
                                        v.to_str().unwrap_or("").to_string(),
                                    );
                                }
                                let body_bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|c| c.to_bytes())
                                    .unwrap_or_default();
                                let body = String::from_utf8_lossy(&body_bytes).to_string();
                                let (idx, snap) = {
                                    let mut g = reqs_c.lock().unwrap();
                                    let i = g.len();
                                    let cap = CapturedReq { path, headers, body };
                                    g.push(cap.clone());
                                    (i, cap)
                                };
                                let (st, hdrs, resp_body) = handler(snap, idx);
                                let mut b =
                                    Response::builder().status(StatusCode::from_u16(st).unwrap());
                                for (k, v) in hdrs {
                                    b = b.header(k, v);
                                }
                                Ok::<_, hyper::Error>(
                                    b.body(Full::new(Bytes::from(resp_body))).unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    (format!("http://{addr}"), reqs)
}

fn json_resp(status: u16, v: Value) -> (u16, Vec<(String, String)>, String) {
    (
        status,
        vec![("content-type".into(), "application/json".into())],
        v.to_string(),
    )
}

fn slack_creds() -> ResolvedConnectorCreds {
    ResolvedConnectorCreds {
        auth_type: "BOT_TOKEN".into(),
        vendor: Some("slack".into()),
        creds: json!({ "botToken": "xoxb-invented-test-token" }),
    }
}

fn sample_file() -> Value {
    encode_file_handle(b"hello slack", "report.txt", "text/plain")
}

fn make_rewrites(base: &str) -> HashMap<String, String> {
    let mut rw = HashMap::new();
    rw.insert("https://slack.com".into(), base.to_string());
    rw.insert("https://files.slack.com".into(), base.to_string());
    rw
}

fn make_http_opts(base: &str) -> HttpGuardOptions {
    let mut opts = HttpGuardOptions::default();
    opts.allow_private_ips = true;
    opts.test_origin_rewrites = make_rewrites(base);
    opts
}

async fn run_upload(inputs: Value, base: &str) -> Result<Value, kf_engine::connectors::helpers::ConnectorError> {
    let conn = slack_creds();
    let http_opts = make_http_opts(base);
    let witness = EffectWitness::default();
    let clock = || "2026-01-01T00:00:00.000Z".to_string();
    let ctx = ConnectorContext {
        component_id: "slack.slack_upload_file",
        version: 3,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn),
        http_opts: &http_opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock,
        flow_run_id: "run-slack-test",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    };
    execute(&ctx).await
}

fn form_value(body: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    body.split('&')
        .find_map(|pair| pair.strip_prefix(&prefix))
        .map(str::to_string)
}

#[tokio::test]
async fn slack_upload_multi_channel_csv_array_and_zero_channels() {
    let (base, reqs) = spawn_mock(|req, idx| {
        if req.path == "/api/files.getUploadURLExternal" {
            let n = (idx / 3) + 1;
            json_resp(
                200,
                json!({
                    "ok": true,
                    "upload_url": format!("https://files.slack.com/upload/v1/{n}"),
                    "file_id": format!("F{n}")
                }),
            )
        } else if req.path.starts_with("/upload/v1/") {
            (
                200,
                vec![("content-type".into(), "text/plain".into())],
                "OK - 11".into(),
            )
        } else if req.path == "/api/files.completeUploadExternal" {
            let n = (idx / 3) + 1;
            json_resp(
                200,
                json!({
                    "ok": true,
                    "files": [{
                        "id": format!("F{n}"),
                        "permalink": format!("https://acme.slack.com/files/F{n}")
                    }]
                }),
            )
        } else {
            json_resp(404, json!({ "ok": false, "error": "not_found" }))
        }
    })
    .await;

    // 1. Comma-separated string with whitespace, BOM, and empty slot.
    let out = run_upload(
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "file": sample_file(),
            "channels": " C1 , \u{FEFF}C2 , , C3 ",
            "filename": "report.txt"
        }),
        &base,
    )
    .await
    .expect("csv multi-channel upload");
    assert_eq!(out["fileId"], "F1");
    assert_eq!(out["permalink"], "https://acme.slack.com/files/F1");
    assert_eq!(
        out["files"],
        json!([
            { "fileId": "F1", "permalink": "https://acme.slack.com/files/F1" },
            { "fileId": "F2", "permalink": "https://acme.slack.com/files/F2" },
            { "fileId": "F3", "permalink": "https://acme.slack.com/files/F3" }
        ])
    );
    {
        let log = reqs.lock().unwrap();
        assert_eq!(log.len(), 9);
        assert_eq!(form_value(&log[2].body, "channel_id").as_deref(), Some("C1"));
        assert_eq!(form_value(&log[5].body, "channel_id").as_deref(), Some("C2"));
        assert_eq!(form_value(&log[8].body, "channel_id").as_deref(), Some("C3"));
    }

    // 2. JSON array input.
    reqs.lock().unwrap().clear();
    let out_arr = run_upload(
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "file": sample_file(),
            "channels": [" CA ", "", "CB"],
            "filename": "report.txt"
        }),
        &base,
    )
    .await
    .expect("array multi-channel upload");
    assert_eq!(out_arr["files"].as_array().unwrap().len(), 2);
    {
        let log = reqs.lock().unwrap();
        assert_eq!(log.len(), 6);
        assert_eq!(form_value(&log[2].body, "channel_id").as_deref(), Some("CA"));
        assert_eq!(form_value(&log[5].body, "channel_id").as_deref(), Some("CB"));
    }

    // 3. Zero channels — uploads once with no channel_id.
    reqs.lock().unwrap().clear();
    let out_zero = run_upload(
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "file": sample_file(),
            "channels": " , \u{FEFF} ",
            "filename": "report.txt"
        }),
        &base,
    )
    .await
    .expect("zero-channel upload");
    assert_eq!(out_zero["fileId"], "F1");
    assert_eq!(out_zero["files"].as_array().unwrap().len(), 1);
    {
        let log = reqs.lock().unwrap();
        assert_eq!(log.len(), 3);
        assert_eq!(form_value(&log[2].body, "channel_id"), None);
    }
}

#[tokio::test]
async fn slack_upload_partial_failure_messages_and_token_redaction() {
    let (base, _reqs) = spawn_mock(|req, idx| {
        if idx == 0 {
            json_resp(
                200,
                json!({
                    "ok": true,
                    "upload_url": "https://files.slack.com/upload/v1/1",
                    "file_id": "F1"
                }),
            )
        } else if idx == 1 {
            (
                200,
                vec![("content-type".into(), "text/plain".into())],
                "OK".into(),
            )
        } else if idx == 2 {
            json_resp(200, json!({ "ok": true, "files": [{ "id": "F1" }] }))
        } else if req.path == "/api/files.getUploadURLExternal" {
            json_resp(200, json!({ "ok": false, "error": "invalid_auth" }))
        } else {
            json_resp(500, json!({ "ok": false }))
        }
    })
    .await;

    // 0 untried channels (1 of 2 failed).
    let err2 = run_upload(
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "file": sample_file(),
            "channels": "C1,C2",
            "filename": "a.txt"
        }),
        &base,
    )
    .await
    .expect_err("partial failure 2 channels");
    assert_eq!(err2.code, "CONNECTOR_AUTH_FAILED");
    assert!(!err2.retryable);
    assert!(err2.repeat_unsafe);
    assert_eq!(
        err2.message,
        "The file is in C1 (F1). The upload to C2 failed: invalid_auth"
    );

    // 1 untried channel (1 of 3 failed).
    let (base3, _) = spawn_mock(|_req, idx| match idx {
        0 => json_resp(
            200,
            json!({ "ok": true, "upload_url": "https://files.slack.com/upload/v1/1", "file_id": "F1" }),
        ),
        1 => (200, vec![], "OK".into()),
        2 => json_resp(200, json!({ "ok": true, "files": [{ "id": "F1" }] })),
        _ => json_resp(200, json!({ "ok": false, "error": "xoxb-secret-999-token" })),
    })
    .await;
    let err3 = run_upload(
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "file": sample_file(),
            "channels": "C1,C2,C3",
            "filename": "a.txt"
        }),
        &base3,
    )
    .await
    .expect_err("partial failure 3 channels");
    assert_eq!(err3.code, "CONNECTOR_API_ERROR");
    assert!(!err3.retryable);
    assert!(err3.repeat_unsafe);
    assert_eq!(
        err3.message,
        "The file is in C1 (F1). The upload to C2 failed, and C3 was not tried: [redacted-slack-token]"
    );

    // 2 untried channels (1 of 4 failed).
    let (base4, _) = spawn_mock(|_req, idx| match idx {
        0 => json_resp(
            200,
            json!({ "ok": true, "upload_url": "https://files.slack.com/upload/v1/1", "file_id": "F1" }),
        ),
        1 => (200, vec![], "OK".into()),
        2 => json_resp(200, json!({ "ok": true, "files": [{ "id": "F1" }] })),
        _ => json_resp(200, json!({ "ok": false, "error": "channel_not_found" })),
    })
    .await;
    let err4 = run_upload(
        json!({
            "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
            "file": sample_file(),
            "channels": "C1,C2,C3,C4",
            "filename": "a.txt"
        }),
        &base4,
    )
    .await
    .expect_err("partial failure 4 channels");
    assert_eq!(
        err4.message,
        "The file is in C1 (F1). The upload to C2 failed, and C3, C4 were not tried: channel_not_found"
    );
}

#[tokio::test]
async fn slack_upload_partial_failure_does_not_retry_step() {
    let (base, reqs) = spawn_mock(|_req, idx| match idx {
        0 => json_resp(
            200,
            json!({ "ok": true, "upload_url": "https://files.slack.com/upload/v1/1", "file_id": "F1" }),
        ),
        1 => (200, vec![], "OK".into()),
        2 => json_resp(200, json!({ "ok": true, "files": [{ "id": "F1" }] })),
        _ => json_resp(500, json!({ "ok": false, "error": "internal_error" })),
    })
    .await;

    let snap: RunSnapshot = serde_json::from_value(json!({
        "runId": "run-slack-no-retry",
        "creds": {
            "11111111-1111-4111-8111-111111111111": {
                "authType": "BOT_TOKEN",
                "botToken": "xoxb-invented-test-token"
            }
        },
        "nodes": [
            {
                "id": "up",
                "componentId": "slack.slack_upload_file",
                "componentVersion": 3,
                "data": {
                    "connectorInstanceId": "11111111-1111-4111-8111-111111111111",
                    "file": sample_file(),
                    "channels": "C1,C2",
                    "filename": "a.txt",
                    "errorPolicy": {
                        "retryOnFail": true,
                        "maxTries": 3,
                        "waitBetweenTriesMs": 0,
                        "onError": "stop"
                    }
                }
            }
        ],
        "edges": []
    }))
    .expect("snapshot");

    let opts = EngineOptions {
        clock: Arc::new(|| "2026-01-01T00:00:00.000Z".to_string()),
        test_origin_rewrites: make_rewrites(&base),
        allow_private_ips: true,
        collect_events: true,
        ..Default::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "FAILED");
    assert_eq!(
        reqs.lock().unwrap().len(),
        4,
        "must not retry step after channel 1 succeeded (3 calls for C1 + 1 failed call for C2)"
    );
    assert_eq!(
        res.events
            .iter()
            .filter(|e| e.event_type == "vertex-retrying")
            .count(),
        0,
        "partial upload failure must emit 0 vertex-retrying events"
    );
}

#[tokio::test]
async fn jira_api_request_supports_jira_oauth2_beyond_node_gap() {
    let (base, reqs) = spawn_mock(|_req, _idx| {
        json_resp(200, json!({ "items": [{ "id": "1" }] }))
    })
    .await;

    let cloud_id = "11111111-1111-4111-8111-111111111111";
    let conn = ResolvedConnectorCreds {
        auth_type: "JIRA_OAUTH2".into(),
        vendor: Some("jira".into()),
        creds: json!({
            "cloudId": cloud_id,
            "accessToken": "jira_oauth_invented"
        }),
    };
    let mut rewrites = HashMap::new();
    rewrites.insert("https://api.atlassian.com".into(), base);
    let mut http_opts = HttpGuardOptions::default();
    http_opts.allow_private_ips = true;
    http_opts.test_origin_rewrites = rewrites;
    let witness = EffectWitness::default();
    let clock = || "2026-01-01T00:00:00.000Z".to_string();
    let inputs = json!({
        "connectorInstanceId": cloud_id,
        "method": "GET",
        "path": "/items"
    });
    let ctx = ConnectorContext {
        component_id: "jira.jira_api_request",
        version: 1,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn),
        http_opts: &http_opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock,
        flow_run_id: "run-jira-oauth2",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    };
    let out = execute(&ctx).await.expect("jira_api_request JIRA_OAUTH2");
    assert_eq!(out["status"], 200);
    let log = reqs.lock().unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].path, format!("/ex/jira/{cloud_id}/rest/api/3/items"));
    assert_eq!(
        log[0].headers.get("authorization").map(String::as_str),
        Some("Bearer jira_oauth_invented")
    );
}
