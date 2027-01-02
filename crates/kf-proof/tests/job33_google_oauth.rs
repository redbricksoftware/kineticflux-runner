//! Job 33.1 proof tests: Google OAuth2 platform refresh, per-run single-flight cache,
//! `INCLUDED_SCOPES` enforcement, redirect refusal, error classification, and secret hygiene.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&'static str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for &(k, v) in pairs {
            saved.push((k, std::env::var(k).ok()));
            unsafe {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, v) in self.saved.drain(..) {
            unsafe {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
}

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

fn make_opts(token_origin: &str, api_origin: &str, api_host: &str) -> HttpGuardOptions {
    let mut opts = HttpGuardOptions::default();
    opts.allow_private_ips = true;
    opts.test_origin_rewrites
        .insert("https://oauth2.googleapis.com".to_string(), token_origin.to_string());
    opts.test_origin_rewrites
        .insert(api_host.to_string(), api_origin.to_string());
    opts
}

fn make_conn(creds: Value) -> ResolvedConnectorCreds {
    ResolvedConnectorCreds {
        vendor: Some("google".to_string()),
        auth_type: "GOOGLE_OAUTH2".to_string(),
        creds,
    }
}

fn fixed_clock(ms: i64) -> Box<dyn Fn() -> String + Send + Sync> {
    let dt = chrono::DateTime::from_timestamp_millis(ms).unwrap();
    let s = dt.to_rfc3339();
    Box::new(move || s.clone())
}

fn atomic_clock(ms: Arc<AtomicU64>) -> Box<dyn Fn() -> String + Send + Sync> {
    Box::new(move || {
        let v = ms.load(Ordering::SeqCst) as i64;
        chrono::DateTime::from_timestamp_millis(v).unwrap().to_rfc3339()
    })
}

#[tokio::test]
async fn platform_oauth_refreshes_for_typed_step_and_passthroughs_and_blocks_redirect() {
    let _lk = ENV_LOCK.lock().unwrap();
    let _env = EnvGuard::set(&[
        ("GOOGLE_CLIENT_ID", Some("invented-client-id-33")),
        ("GOOGLE_CLIENT_SECRET", Some("invented-client-secret-33")),
        ("GOOGLE_ADS_DEVELOPER_TOKEN", Some("invented-gads-dev-tok")),
    ]);

    let (token_origin, token_reqs) = spawn_mock(|_req, _| {
        (
            200,
            vec![("content-type".into(), "application/json".into())],
            json!({ "access_token": "ya29.minted-platform-tok", "expires_in": 3600 }).to_string(),
        )
    })
    .await;
    let (gmail_origin, gmail_reqs) = spawn_mock(|_req, _| {
        (
            200,
            vec![("content-type".into(), "application/json".into())],
            json!({ "messages": [{ "id": "m1", "threadId": "t1" }], "resultSizeEstimate": 1 }).to_string(),
        )
    })
    .await;
    let (gads_origin, gads_reqs) = spawn_mock(|_req, _| {
        (
            200,
            vec![("content-type".into(), "application/json".into())],
            json!({ "resourceNames": ["customers/123"] }).to_string(),
        )
    })
    .await;

    let conn = make_conn(json!({
        "refreshToken": "1//invented-refresh-token-33",
        "grantedScopes": [
            "https://www.googleapis.com/auth/gmail.modify",
            "https://www.googleapis.com/auth/adwords"
        ],
        "loginCustomerId": "9998887777"
    }));
    let witness = EffectWitness::default();
    let clock = fixed_clock(1_767_225_600_000);

    // 1. Typed step (gmail.modify implies gmail.readonly)
    let opts_gmail = make_opts(&token_origin, &gmail_origin, "https://gmail.googleapis.com");
    let inputs = json!({ "connectorInstanceId": "conn-p1", "maxResults": 10 });
    let res = execute(&ConnectorContext {
        component_id: "google.gmail_list_messages",
        version: 3,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn),
        http_opts: &opts_gmail,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-j33-p1-typed",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("gmail_list_messages should succeed");
    assert_eq!(res["messages"].as_array().unwrap().len(), 1);

    // Verify exact POST /token form body
    {
        let treqs = token_reqs.lock().unwrap();
        assert_eq!(treqs.len(), 1, "expected 1 token mint");
        assert_eq!(treqs[0].method, "POST");
        assert_eq!(treqs[0].path, "/token");
        assert_eq!(
            treqs[0].headers.get("content-type").map(String::as_str),
            Some("application/x-www-form-urlencoded")
        );
        let parsed: HashMap<String, String> =
            url::form_urlencoded::parse(treqs[0].body.as_bytes())
                .into_owned()
                .collect();
        assert_eq!(parsed.get("client_id").map(String::as_str), Some("invented-client-id-33"));
        assert_eq!(parsed.get("client_secret").map(String::as_str), Some("invented-client-secret-33"));
        assert_eq!(parsed.get("refresh_token").map(String::as_str), Some("1//invented-refresh-token-33"));
        assert_eq!(parsed.get("grant_type").map(String::as_str), Some("refresh_token"));
    }
    assert_eq!(
        gmail_reqs.lock().unwrap()[0].headers.get("authorization").map(String::as_str),
        Some("Bearer ya29.minted-platform-tok")
    );

    // 2. Gmail passthrough reuses same token (same flow_run_id + conn_id!)
    let pt_inputs = json!({
        "connectorInstanceId": "conn-p1",
        "method": "GET",
        "path": "/users/me/messages"
    });
    let pt_res = execute(&ConnectorContext {
        component_id: "gmail.gmail_api_request",
        version: 2,
        inputs: &pt_inputs,
        raw_inputs: &pt_inputs,
        connection: Some(&conn),
        http_opts: &opts_gmail,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-j33-p1-typed",
        vertex_id: "v2",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("gmail_api_request should succeed");
    assert_eq!(pt_res["status"], 200);
    assert_eq!(token_reqs.lock().unwrap().len(), 1, "passthrough should reuse cached run token");

    // 3. Google Ads passthrough sends minted bearer + developer-token + login-customer-id
    let opts_gads = make_opts(&token_origin, &gads_origin, "https://googleads.googleapis.com");
    let gads_inputs = json!({
        "connectorInstanceId": "conn-p1",
        "method": "GET",
        "path": "/customers:listAccessibleCustomers"
    });
    let gads_res = execute(&ConnectorContext {
        component_id: "gads.gads_api_request",
        version: 2,
        inputs: &gads_inputs,
        raw_inputs: &gads_inputs,
        connection: Some(&conn),
        http_opts: &opts_gads,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-j33-p1-typed",
        vertex_id: "v3",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("gads_api_request should succeed");
    assert_eq!(gads_res["status"], 200);
    assert_eq!(token_reqs.lock().unwrap().len(), 1, "gads passthrough should reuse cached run token");
    let gh = &gads_reqs.lock().unwrap()[0].headers;
    assert_eq!(gh.get("authorization").map(String::as_str), Some("Bearer ya29.minted-platform-tok"));
    assert_eq!(gh.get("developer-token").map(String::as_str), Some("invented-gads-dev-tok"));
    assert_eq!(gh.get("login-customer-id").map(String::as_str), Some("9998887777"));

    // 4. Redirect from /token MUST NOT be followed (no client_secret/refresh_token leak)
    let (other_origin, other_reqs) = spawn_mock(|_, _| {
        (200, vec![], json!({ "access_token": "other" }).to_string())
    })
    .await;
    let other_loc = format!("{other_origin}/elsewhere");
    let (redir_origin, _) = spawn_mock(move |_, _| {
        (
            302,
            vec![("location".into(), other_loc.clone())],
            String::new(),
        )
    })
    .await;
    let opts_redir = make_opts(&redir_origin, &gmail_origin, "https://gmail.googleapis.com");
    let err = execute(&ConnectorContext {
        component_id: "google.gmail_list_messages",
        version: 3,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn),
        http_opts: &opts_redir,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-j33-p1-redir",
        vertex_id: "v4",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect_err("redirect from /token must fail");
    assert_eq!(other_reqs.lock().unwrap().len(), 0, "redirect target must never be called");
    assert!(!err.message.contains("invented-client-secret-33"));
    assert!(!err.message.contains("1//invented-refresh-token-33"));
}

#[tokio::test]
async fn token_cache_is_singleflight_per_run_and_conn_and_refreshes_on_expiry() {
    let _lk = ENV_LOCK.lock().unwrap();
    let _env = EnvGuard::set(&[
        ("GOOGLE_CLIENT_ID", Some("cid-cache")),
        ("GOOGLE_CLIENT_SECRET", Some("csec-cache")),
    ]);

    let seq = Arc::new(AtomicUsize::new(0));
    let seq_c = Arc::clone(&seq);
    let (token_origin, token_reqs) = spawn_mock(move |_, _| {
        let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
        (
            200,
            vec![("content-type".into(), "application/json".into())],
            json!({ "access_token": format!("ya29.tok-{n}"), "expires_in": 120 }).to_string(),
        )
    })
    .await;
    let (gmail_origin, gmail_reqs) = spawn_mock(|_, _| {
        (
            200,
            vec![("content-type".into(), "application/json".into())],
            json!({ "messages": [] }).to_string(),
        )
    })
    .await;

    let clock_ms = Arc::new(AtomicU64::new(1_767_225_600_000));
    let conn = Arc::new(make_conn(json!({
        "refreshToken": "1//refresh-cache",
        "grantedScopes": ["https://mail.google.com/"]
    })));
    let opts = Arc::new(make_opts(&token_origin, &gmail_origin, "https://gmail.googleapis.com"));

    // 4 concurrent calls in same (run, conn) -> exactly 1 /token request
    let mut handles = Vec::new();
    for i in 0..4 {
        let conn = Arc::clone(&conn);
        let opts = Arc::clone(&opts);
        let cms = Arc::clone(&clock_ms);
        handles.push(tokio::spawn(async move {
            let witness = EffectWitness::default();
            let clock = atomic_clock(cms);
            let inputs = json!({ "connectorInstanceId": "conn-cache-A", "maxResults": 1 });
            let vid = format!("vp-{i}");
            execute(&ConnectorContext {
                component_id: "google.gmail_list_messages",
                version: 3,
                inputs: &inputs,
                raw_inputs: &inputs,
                connection: Some(&conn),
                http_opts: &opts,
                witness: &witness,
                cancel_rx: None,
                clock: clock.as_ref(),
                flow_run_id: "run-cache-1",
                vertex_id: &vid,
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            })
            .await
            .expect("parallel call ok")
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(token_reqs.lock().unwrap().len(), 1, "singleflight must mint once");
    for r in gmail_reqs.lock().unwrap().iter() {
        assert_eq!(r.headers.get("authorization").map(String::as_str), Some("Bearer ya29.tok-1"));
    }

    // Different run_id -> mints token 2
    let witness = EffectWitness::default();
    let clock = atomic_clock(Arc::clone(&clock_ms));
    let inputs_a = json!({ "connectorInstanceId": "conn-cache-A", "maxResults": 1 });
    execute(&ConnectorContext {
        component_id: "google.gmail_list_messages",
        version: 3,
        inputs: &inputs_a,
        raw_inputs: &inputs_a,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-cache-2",
        vertex_id: "v-r2",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .unwrap();
    assert_eq!(token_reqs.lock().unwrap().len(), 2, "new run_id must mint");

    // Different conn_id in run-cache-1 -> mints token 3
    let inputs_b = json!({ "connectorInstanceId": "conn-cache-B", "maxResults": 1 });
    execute(&ConnectorContext {
        component_id: "google.gmail_list_messages",
        version: 3,
        inputs: &inputs_b,
        raw_inputs: &inputs_b,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-cache-1",
        vertex_id: "v-cb",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .unwrap();
    assert_eq!(token_reqs.lock().unwrap().len(), 3, "new conn_id must mint");

    // Advance clock past expires_in (120s) - safety (60s) = 60s -> refreshes token 4
    clock_ms.fetch_add(61_000, Ordering::SeqCst);
    execute(&ConnectorContext {
        component_id: "google.gmail_list_messages",
        version: 3,
        inputs: &inputs_a,
        raw_inputs: &inputs_a,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-cache-1",
        vertex_id: "v-exp",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .unwrap();
    assert_eq!(token_reqs.lock().unwrap().len(), 4, "expired token must refresh");
}

#[tokio::test]
async fn scopes_and_included_scopes_enforced_for_byo_and_platform_before_http() {
    let _lk = ENV_LOCK.lock().unwrap();
    let _env = EnvGuard::set(&[
        ("GOOGLE_CLIENT_ID", Some("cid-sc")),
        ("GOOGLE_CLIENT_SECRET", Some("csec-sc")),
    ]);
    let (token_origin, token_reqs) = spawn_mock(|_, _| {
        (200, vec![], json!({ "access_token": "ya29.sc", "expires_in": 3600 }).to_string())
    })
    .await;
    let (sheets_origin, sheets_reqs) = spawn_mock(|_, _| {
        (200, vec![], json!({ "sheets": [] }).to_string())
    })
    .await;
    let opts = make_opts(&token_origin, &sheets_origin, "https://sheets.googleapis.com");
    let witness = EffectWitness::default();
    let clock = fixed_clock(1_767_225_600_000);

    // 1. Missing scope on BYO -> fails before API call with exact Node text
    let byo_missing = make_conn(json!({
        "accessToken": "ya29.byo-no-scope",
        "grantedScopes": ["https://www.googleapis.com/auth/calendar.readonly"]
    }));
    let inputs = json!({ "connectorInstanceId": "conn-sc-1", "spreadsheetId": "ss-1" });
    let err = execute(&ConnectorContext {
        component_id: "google.gsheets_list_sheets",
        version: 3,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&byo_missing),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-sc-1",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect_err("missing scope must fail");
    assert_eq!(err.code, "CONNECTOR_AUTH_FAILED");
    assert_eq!(
        err.message,
        "Component \"GSheetsListSheetsComponent\" requires Google scope(s) the connected account hasn't granted: https://www.googleapis.com/auth/spreadsheets.readonly. Re-connect the Google account in Settings → Connectors to consent to the missing permissions."
    );
    assert_eq!(sheets_reqs.lock().unwrap().len(), 0);

    // 2. Missing scope on platform-OAuth -> fails BEFORE /token mint
    let plat_missing = make_conn(json!({
        "refreshToken": "1//ref-no-scope",
        "grantedScopes": []
    }));
    let err_p = execute(&ConnectorContext {
        component_id: "google.gsheets_list_sheets",
        version: 3,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&plat_missing),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-sc-2",
        vertex_id: "v2",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect_err("platform missing scope must fail before /token");
    assert_eq!(err_p.code, "CONNECTOR_AUTH_FAILED");
    assert_eq!(token_reqs.lock().unwrap().len(), 0);

    // 3. Broad scope `drive` satisfies `spreadsheets.readonly` on BYO
    let byo_broad = make_conn(json!({
        "accessToken": "ya29.byo-drive",
        "grantedScopes": ["https://www.googleapis.com/auth/drive"]
    }));
    let ok = execute(&ConnectorContext {
        component_id: "google.gsheets_list_sheets",
        version: 3,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&byo_broad),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-sc-3",
        vertex_id: "v3",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("drive scope implies spreadsheets.readonly");
    assert!(ok.is_object());
    assert_eq!(token_reqs.lock().unwrap().len(), 0, "BYO must never hit /token");
    assert_eq!(sheets_reqs.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn token_errors_classify_correctly_and_never_leak_secrets() {
    let _lk = ENV_LOCK.lock().unwrap();
    let witness = EffectWitness::default();
    let clock = fixed_clock(1_767_225_600_000);
    let inputs = json!({ "connectorInstanceId": "conn-err", "maxResults": 1 });
    let conn = make_conn(json!({
        "refreshToken": "1//secret-refresh-xyz",
        "grantedScopes": ["https://www.googleapis.com/auth/gmail.readonly"]
    }));

    // 1. Missing GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET
    {
        let _env = EnvGuard::set(&[("GOOGLE_CLIENT_ID", None), ("GOOGLE_CLIENT_SECRET", None)]);
        let opts = make_opts("http://127.0.0.1:1", "http://127.0.0.1:1", "https://gmail.googleapis.com");
        let e = execute(&ConnectorContext {
            component_id: "google.gmail_list_messages",
            version: 3,
            inputs: &inputs,
            raw_inputs: &inputs,
            connection: Some(&conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: clock.as_ref(),
            flow_run_id: "run-err-env",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .unwrap_err();
        assert_eq!(e.code, "CONNECTOR_AUTH_FAILED");
        assert!(!e.retryable);
        assert!(e.message.contains("GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET"));
    }

    // 2. Neither accessToken nor refreshToken
    {
        let _env = EnvGuard::set(&[("GOOGLE_CLIENT_ID", Some("cid")), ("GOOGLE_CLIENT_SECRET", Some("csec-xyz"))]);
        let opts = make_opts("http://127.0.0.1:1", "http://127.0.0.1:1", "https://gmail.googleapis.com");
        let empty = make_conn(json!({ "grantedScopes": ["https://www.googleapis.com/auth/gmail.readonly"] }));
        let e = execute(&ConnectorContext {
            component_id: "google.gmail_list_messages",
            version: 3,
            inputs: &inputs,
            raw_inputs: &inputs,
            connection: Some(&empty),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: clock.as_ref(),
            flow_run_id: "run-err-empty",
            vertex_id: "v2",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .unwrap_err();
        assert_eq!(e.code, "CONNECTOR_AUTH_FAILED");
        assert!(e.message.contains("neither accessToken (BYO) nor refreshToken (platform)"));
    }

    // 3. /token 400 (invalid_grant echoing secrets) -> non-retryable AUTH_FAILED, redacted
    //    /token 429 -> retryable RATE_LIMITED
    //    /token 500 -> retryable NETWORK_ERROR
    //    /token 200 without access_token -> non-retryable AUTH_FAILED
    let _env = EnvGuard::set(&[("GOOGLE_CLIENT_ID", Some("cid-e")), ("GOOGLE_CLIENT_SECRET", Some("csec-echo-secret"))]);
    for (label, status, body, exp_code, exp_retry) in [
        (
            "400",
            400u16,
            r#"{"error":"invalid_grant","client_secret":"csec-echo-secret","detail":"1//secret-refresh-xyz"}"#,
            "CONNECTOR_AUTH_FAILED",
            false,
        ),
        ("429", 429, r#"{"error":"rate_limit"}"#, "CONNECTOR_RATE_LIMITED", true),
        ("500", 500, r#"{"error":"internal"}"#, "CONNECTOR_NETWORK_ERROR", true),
        ("200-no-tok", 200, r#"{"expires_in":3600}"#, "CONNECTOR_AUTH_FAILED", false),
    ] {
        let body_s = body.to_string();
        let (tok_origin, _) = spawn_mock(move |_, _| {
            (status, vec![("content-type".into(), "application/json".into())], body_s.clone())
        })
        .await;
        let opts = make_opts(&tok_origin, "http://127.0.0.1:1", "https://gmail.googleapis.com");
        let run_id = format!("run-err-{label}");
        let e = execute(&ConnectorContext {
            component_id: "google.gmail_list_messages",
            version: 3,
            inputs: &inputs,
            raw_inputs: &inputs,
            connection: Some(&conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: clock.as_ref(),
            flow_run_id: &run_id,
            vertex_id: "ve",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .unwrap_err();
        assert_eq!(e.code, exp_code, "case {label}: {:?}", e);
        assert_eq!(e.retryable, exp_retry, "case {label}: {:?}", e);
        assert!(!e.message.contains("csec-echo-secret"), "secret leaked in {label}: {}", e.message);
        assert!(!e.message.contains("1//secret-refresh-xyz"), "refresh token leaked in {label}: {}", e.message);
    }
}

#[tokio::test]
async fn job31b2_redacts_secret_spanning_200_char_cut_before_truncating() {
    let _lk = ENV_LOCK.lock().unwrap();
    let secret_refresh = "1//SPANNING_REFRESH_TOKEN_SHOULD_BE_REDACTED_1234567890";
    let secret_client = "SPANNING_CLIENT_SECRET_SHOULD_BE_REDACTED_0987654321";
    let _env = EnvGuard::set(&[
        ("GOOGLE_CLIENT_ID", Some("cid-span")),
        ("GOOGLE_CLIENT_SECRET", Some(secret_client)),
    ]);
    // Pad so the secret starts around char 185 and crosses char 200!
    let pad = "x".repeat(185);
    let body = format!(r#"{{"error":"invalid_grant","msg":"{pad}{secret_refresh} {secret_client}"}}"#);
    // Expected prefix of secret must NOT survive truncation!
    let (tok_origin, _) = spawn_mock(move |_, _| {
        (400, vec![("content-type".into(), "application/json".into())], body.clone())
    })
    .await;
    let opts = make_opts(&tok_origin, "http://127.0.0.1:1", "https://gmail.googleapis.com");
    let conn = make_conn(json!({
        "refreshToken": secret_refresh,
        "grantedScopes": ["https://www.googleapis.com/auth/gmail.readonly"]
    }));
    let inputs = json!({ "connectorInstanceId": "conn-span", "maxResults": 1 });
    let witness = EffectWitness::default();
    let clock = fixed_clock(1_767_225_600_000);
    let e = execute(&ConnectorContext {
        component_id: "google.gmail_list_messages",
        version: 3,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-31b2-span",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .unwrap_err();
    assert_eq!(e.code, "CONNECTOR_AUTH_FAILED");
    assert!(
        !e.message.contains("SPANNING_REFRESH"),
        "partial refresh secret leaked across 200-char cut: {}",
        e.message
    );
    assert!(
        !e.message.contains("SPANNING_CLIENT"),
        "partial client secret leaked across 200-char cut: {}",
        e.message
    );
}

#[tokio::test]
async fn job31b3_forgets_cached_google_token_on_401_so_next_call_remints() {
    let _lk = ENV_LOCK.lock().unwrap();
    let _env = EnvGuard::set(&[
        ("GOOGLE_CLIENT_ID", Some("cid-401")),
        ("GOOGLE_CLIENT_SECRET", Some("csec-401")),
    ]);
    let tok_seq = Arc::new(AtomicUsize::new(0));
    let tok_seq_c = Arc::clone(&tok_seq);
    let (token_origin, token_reqs) = spawn_mock(move |_, _| {
        let n = tok_seq_c.fetch_add(1, Ordering::SeqCst) + 1;
        (
            200,
            vec![("content-type".into(), "application/json".into())],
            json!({ "access_token": format!("ya29.tok-401-{n}"), "expires_in": 3600 }).to_string(),
        )
    })
    .await;
    let api_seq = Arc::new(AtomicUsize::new(0));
    let api_seq_c = Arc::clone(&api_seq);
    let (gmail_origin, _) = spawn_mock(move |req, _| {
        let n = api_seq_c.fetch_add(1, Ordering::SeqCst);
        let auth = req.headers.get("authorization").cloned().unwrap_or_default();
        if n == 0 {
            assert_eq!(auth, "Bearer ya29.tok-401-1");
            (200, vec![], json!({ "messages": [] }).to_string())
        } else if n == 1 {
            // Cached token gets 401 -> must be forgotten!
            assert_eq!(auth, "Bearer ya29.tok-401-1");
            (401, vec![], r#"{"error":{"message":"Invalid Credentials"}}"#.to_string())
        } else {
            // Third call in same run MUST use freshly minted token 2!
            assert_eq!(auth, "Bearer ya29.tok-401-2");
            (200, vec![], json!({ "messages": [{ "id": "ok-after-remint", "threadId": "t" }] }).to_string())
        }
    })
    .await;

    let opts = make_opts(&token_origin, &gmail_origin, "https://gmail.googleapis.com");
    let conn = make_conn(json!({
        "refreshToken": "1//refresh-401-forget",
        "grantedScopes": ["https://www.googleapis.com/auth/gmail.readonly"]
    }));
    let inputs = json!({ "connectorInstanceId": "conn-401", "maxResults": 1 });
    let witness = EffectWitness::default();
    let clock = fixed_clock(1_767_225_600_000);

    // 1. Mints tok-1 -> 200
    execute(&ConnectorContext {
        component_id: "google.gmail_list_messages",
        version: 3,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-31b3",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("call 1 ok");
    assert_eq!(token_reqs.lock().unwrap().len(), 1);

    // 2. Reuses tok-1 -> 401 -> forgets cache
    let e2 = execute(&ConnectorContext {
        component_id: "google.gmail_list_messages",
        version: 3,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-31b3",
        vertex_id: "v2",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect_err("call 2 gets 401");
    assert_eq!(e2.status, Some(401));
    assert_eq!(token_reqs.lock().unwrap().len(), 1);

    // 3. Same run MUST re-mint tok-2 and succeed!
    let r3 = execute(&ConnectorContext {
        component_id: "google.gmail_list_messages",
        version: 3,
        inputs: &inputs,
        raw_inputs: &inputs,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-31b3",
        vertex_id: "v3",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("call 3 re-mints and succeeds");
    assert_eq!(r3["messages"][0]["id"], "ok-after-remint");
    assert_eq!(token_reqs.lock().unwrap().len(), 2, "must re-mint after 401 evicted cache");
}
