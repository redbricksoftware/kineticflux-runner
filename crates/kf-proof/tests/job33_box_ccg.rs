//! Job 33.2 proof tests: Box Client Credentials Grant (CCG) minting, single 401 re-mint,
//! `authMode` isolation (`chosenCreds`), redirect refusal, and passthrough refusal.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_engine::components::r2a_steps::encode_file_handle;
use kf_engine::connectors::registry::{execute, ConnectorContext};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};
use tokio::net::TcpListener;

#[derive(Clone, Debug)]
struct CapturedReq {
    method: String,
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
                                let method = req.method().to_string();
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
                                let idx = {
                                    let mut g = reqs_c.lock().unwrap();
                                    let i = g.len();
                                    g.push(CapturedReq {
                                        method,
                                        path,
                                        headers,
                                        body,
                                    });
                                    i
                                };
                                let (st, resp_hdrs, resp_body) =
                                    handler(reqs_c.lock().unwrap()[idx].clone(), idx);
                                let mut b = Response::builder()
                                    .status(StatusCode::from_u16(st).unwrap());
                                for (hk, hv) in resp_hdrs {
                                    b = b.header(hk, hv);
                                }
                                Ok::<_, std::convert::Infallible>(
                                    b.body(Full::new(Bytes::from(resp_body))).unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), reqs)
}

fn make_opts(api_origin: &str, upload_origin: &str) -> HttpGuardOptions {
    let mut opts = HttpGuardOptions::default();
    opts.allow_private_ips = true;
    opts.test_origin_rewrites
        .insert("https://api.box.com".to_string(), api_origin.to_string());
    opts.test_origin_rewrites
        .insert("https://upload.box.com".to_string(), upload_origin.to_string());
    opts
}

fn box_conn(creds: Value) -> ResolvedConnectorCreds {
    ResolvedConnectorCreds {
        vendor: Some("box".to_string()),
        auth_type: "API_KEY".to_string(),
        creds,
    }
}

fn clock_fn() -> String {
    "2026-01-01T00:00:00.000Z".to_string()
}

#[tokio::test]
async fn box_ccg_mints_token_for_all_typed_steps_and_ignores_stale_access_token() {
    let tok_seq = Arc::new(AtomicUsize::new(0));
    let tok_seq_c = Arc::clone(&tok_seq);
    let (api_origin, api_reqs) = spawn_mock(move |req, _| {
        if req.path == "/oauth2/token" {
            let n = tok_seq_c.fetch_add(1, Ordering::SeqCst) + 1;
            return (
                200,
                vec![("content-type".into(), "application/json".into())],
                json!({ "access_token": format!("box_ccg_tok_{n}") }).to_string(),
            );
        }
        if req.path.starts_with("/2.0/folders/0/items") {
            return (
                200,
                vec![("content-type".into(), "application/json".into())],
                json!({ "entries": [{ "id": "f1", "type": "file", "name": "a.txt", "size": 5 }], "total_count": 1 }).to_string(),
            );
        }
        if req.path == "/2.0/files/f1/content" {
            return (
                200,
                vec![
                    ("content-type".into(), "text/plain".into()),
                    ("content-disposition".into(), "attachment; filename=\"a.txt\"".into()),
                ],
                "hello".to_string(),
            );
        }
        if req.path == "/2.0/files/f1" && req.method == "DELETE" {
            return (204, vec![], String::new());
        }
        (404, vec![], "{}".to_string())
    })
    .await;
    let (upload_origin, upload_reqs) = spawn_mock(|_, _| {
        (
            201,
            vec![("content-type".into(), "application/json".into())],
            json!({ "entries": [{ "id": "up1", "name": "hello.txt", "size": 5, "created_at": "2026-01-01T00:00:00Z" }] }).to_string(),
        )
    })
    .await;

    let opts = make_opts(&api_origin, &upload_origin);
    let witness = EffectWitness::default();
    // Stale accessToken MUST be ignored when authMode == "ccg"
    let conn = box_conn(json!({
        "authMode": "ccg",
        "accessToken": "stale_dev_token_must_not_be_used",
        "clientId": "box_cid_invented",
        "clientSecret": "box_csec_invented",
        "boxSubjectType": "enterprise",
        "boxSubjectId": "12345"
    }));

    // 1. list_folder
    let in_list = json!({ "connectorInstanceId": "c-box", "folderId": "0" });
    let r_list = execute(&ConnectorContext {
        component_id: "box.box_list_folder",
        version: 1,
        inputs: &in_list,
        raw_inputs: &in_list,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock_fn,
        flow_run_id: "run-box-1",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("list_folder ccg ok");
    assert_eq!(r_list["totalCount"], 1);

    // 2. download_file
    let in_dl = json!({ "connectorInstanceId": "c-box", "fileId": "f1" });
    let r_dl = execute(&ConnectorContext {
        component_id: "box.box_download_file",
        version: 3,
        inputs: &in_dl,
        raw_inputs: &in_dl,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock_fn,
        flow_run_id: "run-box-1",
        vertex_id: "v2",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("download_file ccg ok");
    assert_eq!(r_dl["fileName"], "a.txt");

    // 3. upload_file
    let fh = encode_file_handle(b"hello", "hello.txt", "text/plain");
    let in_up = json!({ "connectorInstanceId": "c-box", "folderId": "0", "file": fh });
    let r_up = execute(&ConnectorContext {
        component_id: "box.box_upload_file",
        version: 4,
        inputs: &in_up,
        raw_inputs: &in_up,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock_fn,
        flow_run_id: "run-box-1",
        vertex_id: "v3",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("upload_file ccg ok");
    assert_eq!(r_up["id"], "up1");
    assert_eq!(
        upload_reqs.lock().unwrap()[0].headers.get("authorization").map(String::as_str),
        Some("Bearer box_ccg_tok_3")
    );

    // 4. delete_file
    let in_del = json!({ "connectorInstanceId": "c-box", "fileId": "f1" });
    let r_del = execute(&ConnectorContext {
        component_id: "box.box_delete_file",
        version: 1,
        inputs: &in_del,
        raw_inputs: &in_del,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock_fn,
        flow_run_id: "run-box-1",
        vertex_id: "v4",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("delete_file ccg ok");
    assert_eq!(r_del["success"], true);

    // Verify form-encoded token request body and stale token never used
    let reqs = api_reqs.lock().unwrap();
    let tok_reqs: Vec<_> = reqs.iter().filter(|r| r.path == "/oauth2/token").collect();
    assert_eq!(tok_reqs.len(), 4);
    let parsed: HashMap<String, String> = url::form_urlencoded::parse(tok_reqs[0].body.as_bytes())
        .into_owned()
        .collect();
    assert_eq!(parsed.get("grant_type").map(String::as_str), Some("client_credentials"));
    assert_eq!(parsed.get("client_id").map(String::as_str), Some("box_cid_invented"));
    assert_eq!(parsed.get("client_secret").map(String::as_str), Some("box_csec_invented"));
    assert_eq!(parsed.get("box_subject_type").map(String::as_str), Some("enterprise"));
    assert_eq!(parsed.get("box_subject_id").map(String::as_str), Some("12345"));
    for r in reqs.iter().filter(|r| r.path != "/oauth2/token") {
        assert_ne!(
            r.headers.get("authorization").map(String::as_str),
            Some("Bearer stale_dev_token_must_not_be_used")
        );
    }

    // 5. box_api_request passthrough refuses ccg mode even when stale accessToken exists
    let in_pt = json!({ "connectorInstanceId": "c-box", "method": "GET", "path": "/users/me" });
    let pt_err = execute(&ConnectorContext {
        component_id: "box.box_api_request",
        version: 1,
        inputs: &in_pt,
        raw_inputs: &in_pt,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock_fn,
        flow_run_id: "run-box-1",
        vertex_id: "v5",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect_err("box_api_request must reject ccg");
    assert_eq!(pt_err.code, "CONNECTOR_AUTH_FAILED");
    assert!(pt_err.message.contains("Client Credentials Grant"));
}

#[tokio::test]
async fn box_ccg_remints_once_on_401_and_developer_token_does_not() {
    let tok_seq = Arc::new(AtomicUsize::new(0));
    let tok_seq_c = Arc::clone(&tok_seq);
    let (api_origin, api_reqs) = spawn_mock(move |req, _| {
        if req.path == "/oauth2/token" {
            let n = tok_seq_c.fetch_add(1, Ordering::SeqCst) + 1;
            return (
                200,
                vec![("content-type".into(), "application/json".into())],
                json!({ "access_token": format!("fresh_{n}") }).to_string(),
            );
        }
        if req.headers.get("authorization").map(String::as_str) == Some("Bearer fresh_2") {
            return (
                200,
                vec![("content-type".into(), "application/json".into())],
                json!({ "entries": [], "total_count": 0 }).to_string(),
            );
        }
        (401, vec![("content-type".into(), "application/json".into())], r#"{"message":"expired"}"#.to_string())
    })
    .await;
    let opts = make_opts(&api_origin, &api_origin);
    let witness = EffectWitness::default();
    let in_list = json!({ "connectorInstanceId": "c-box", "folderId": "0" });

    // Legacy connection with both accessToken and CCG -> seeds accessToken, re-mints once on 401
    // (Wait: mock accepts fresh_2, so let's give it a CCG-only connection where first mint fresh_1 gets 401, second mint fresh_2 gets 200!)
    let ccg_conn = box_conn(json!({
        "authMode": "ccg",
        "clientId": "cid",
        "clientSecret": "csec",
        "boxSubjectType": "user",
        "boxSubjectId": "u99"
    }));
    let ok = execute(&ConnectorContext {
        component_id: "box.box_list_folder",
        version: 1,
        inputs: &in_list,
        raw_inputs: &in_list,
        connection: Some(&ccg_conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock_fn,
        flow_run_id: "run-box-401",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("should succeed after single 401 re-mint");
    assert_eq!(ok["totalCount"], 0);
    assert_eq!(tok_seq.load(Ordering::SeqCst), 2, "must mint initial + 1 re-mint");

    // authMode == "developerToken" with leftover CCG fields MUST NOT re-mint on 401
    let dev_conn = box_conn(json!({
        "authMode": "developerToken",
        "accessToken": "dev_expired",
        "clientId": "cid",
        "clientSecret": "csec",
        "boxSubjectType": "user",
        "boxSubjectId": "u99"
    }));
    let before = api_reqs.lock().unwrap().iter().filter(|r| r.path == "/oauth2/token").count();
    let err = execute(&ConnectorContext {
        component_id: "box.box_list_folder",
        version: 1,
        inputs: &in_list,
        raw_inputs: &in_list,
        connection: Some(&dev_conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock_fn,
        flow_run_id: "run-box-dev",
        vertex_id: "v2",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect_err("developerToken must not re-mint on 401");
    assert_eq!(err.code, "CONNECTOR_AUTH_FAILED");
    assert_eq!(err.status, Some(401));
    let after = api_reqs.lock().unwrap().iter().filter(|r| r.path == "/oauth2/token").count();
    assert_eq!(after, before, "developerToken must never hit /oauth2/token");
}

#[tokio::test]
async fn box_ccg_errors_and_redirect_refusal() {
    let (other_origin, other_reqs) = spawn_mock(|_, _| {
        (200, vec![], json!({ "access_token": "other" }).to_string())
    })
    .await;
    let other_loc = format!("{other_origin}/elsewhere");
    let (redir_origin, _) = spawn_mock(move |_, _| {
        (302, vec![("location".into(), other_loc.clone())], String::new())
    })
    .await;
    let opts = make_opts(&redir_origin, &redir_origin);
    let witness = EffectWitness::default();
    let conn = box_conn(json!({
        "authMode": "ccg",
        "clientId": "cid",
        "clientSecret": "box_super_secret_xyz",
        "boxSubjectType": "enterprise",
        "boxSubjectId": "1"
    }));
    let in_list = json!({ "connectorInstanceId": "c-box", "folderId": "0" });
    let err = execute(&ConnectorContext {
        component_id: "box.box_list_folder",
        version: 1,
        inputs: &in_list,
        raw_inputs: &in_list,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock_fn,
        flow_run_id: "run-box-redir",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect_err("redirect from /oauth2/token must fail");
    assert_eq!(other_reqs.lock().unwrap().len(), 0);
    assert!(!err.message.contains("box_super_secret_xyz"));

    // Incomplete CCG -> clear CONNECTOR_AUTH_FAILED
    let incomplete = box_conn(json!({ "authMode": "ccg", "clientId": "only-id" }));
    let err_inc = execute(&ConnectorContext {
        component_id: "box.box_list_folder",
        version: 1,
        inputs: &in_list,
        raw_inputs: &in_list,
        connection: Some(&incomplete),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock_fn,
        flow_run_id: "run-box-inc",
        vertex_id: "v2",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .unwrap_err();
    assert_eq!(err_inc.code, "CONNECTOR_AUTH_FAILED");
    assert!(err_inc.message.contains("Client Credentials Grant field set"));
}
