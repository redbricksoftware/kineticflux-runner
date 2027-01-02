//! Job 33.11 (GitHub App shared auth), Job 33.3b (5 OAuth2/App passthroughs),
//! and Job 31b.2 (redact-before-truncate boundary tests for Databricks, Mixpanel, Discord).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_engine::components::r2b_steps::{run_discord_message, R2bStepContext};
use kf_engine::connectors::groups::g16::databricks::redact_databricks_secret;
use kf_engine::connectors::registry::{execute, ConnectorContext};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::json;
use tokio::net::TcpListener;

#[derive(Clone, Debug)]
struct CapturedReq {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    #[allow(dead_code)]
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

fn make_opts(host: &str, origin: &str) -> HttpGuardOptions {
    let mut opts = HttpGuardOptions::default();
    opts.allow_private_ips = true;
    opts.test_origin_rewrites
        .insert(host.to_string(), origin.to_string());
    opts
}

fn atomic_clock(ms: Arc<AtomicU64>) -> Box<dyn Fn() -> String + Send + Sync> {
    Box::new(move || {
        let v = ms.load(Ordering::SeqCst) as i64;
        chrono::DateTime::from_timestamp_millis(v).unwrap().to_rfc3339()
    })
}

#[tokio::test]
async fn github_app_signs_escaped_pem_caches_forgets_on_401_and_works_in_passthrough() {
    let raw_pem = kf_proof::wire_signatures::expand_test_rsa_placeholder("$TEST_RSA_PRIVATE_KEY_PEM");
    let escaped_pem = raw_pem.replace('\n', "\\n");

    let mint_seq = Arc::new(AtomicUsize::new(0));
    let mint_seq_c = Arc::clone(&mint_seq);
    let api_seq = Arc::new(AtomicUsize::new(0));
    let api_seq_c = Arc::clone(&api_seq);
    let (gh_origin, gh_reqs) = spawn_mock(move |req, _| {
        if req.method == "POST" && req.path == "/app/installations/42/access_tokens" {
            let n = mint_seq_c.fetch_add(1, Ordering::SeqCst) + 1;
            let auth = req.headers.get("authorization").cloned().unwrap_or_default();
            assert!(auth.starts_with("bearer eyJ"), "expected RS256 JWT bearer, got {auth}");
            return (
                201,
                vec![("content-type".into(), "application/json".into())],
                json!({
                    "token": format!("ghs_inst_tok_{n}"),
                    "expires_at": "2026-01-01T00:10:00Z"
                })
                .to_string(),
            );
        }
        if req.path.starts_with("/installation/repositories") {
            return (
                200,
                vec![("content-type".into(), "application/json".into())],
                json!({ "repositories": [{ "full_name": "acme/repo", "private": true, "html_url": "https://github.com/acme/repo", "description": "d" }] }).to_string(),
            );
        }
        if req.path == "/repos/acme/repo/issues" && req.method == "POST" {
            return (
                201,
                vec![("content-type".into(), "application/json".into())],
                json!({ "id": 10, "number": 7, "html_url": "https://github.com/acme/repo/issues/7" }).to_string(),
            );
        }
        if req.path == "/repos/acme/repo" {
            let n = api_seq_c.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // First passthrough call uses cached ghs_inst_tok_1 -> return 401 to trigger forget!
                return (401, vec![], json!({ "message": "Bad credentials" }).to_string());
            }
            return (200, vec![], json!({ "full_name": "acme/repo" }).to_string());
        }
        (404, vec![], "{}".to_string())
    })
    .await;

    let opts = make_opts("https://api.github.com", &gh_origin);
    let witness = EffectWitness::default();
    let clock_ms = Arc::new(AtomicU64::new(1_767_225_600_000)); // 2026-01-01T00:00:00Z
    let clock = atomic_clock(Arc::clone(&clock_ms));
    let conn = ResolvedConnectorCreds {
        vendor: Some("github".to_string()),
        auth_type: "GITHUB_APP".to_string(),
        creds: json!({
            "appId": "12345",
            "privateKey": escaped_pem,
            "installationId": "42"
        }),
    };

    // 1. Typed list-repos mints token #1
    let in_list = json!({ "connectorInstanceId": "c-gh" });
    let r_list = execute(&ConnectorContext {
        component_id: "github.github-list-repos",
        version: 2,
        inputs: &in_list,
        raw_inputs: &in_list,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-gh-1",
        vertex_id: "v1",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("list-repos with GITHUB_APP ok");
    assert_eq!(r_list["repos"][0]["fullName"], "acme/repo");
    assert_eq!(mint_seq.load(Ordering::SeqCst), 1);

    // 2. Typed create-issue reuses cached token #1
    let in_issue = json!({ "connectorInstanceId": "c-gh", "owner": "acme", "repo": "repo", "title": "hi" });
    let r_issue = execute(&ConnectorContext {
        component_id: "github.github-create-issue",
        version: 1,
        inputs: &in_issue,
        raw_inputs: &in_issue,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-gh-2",
        vertex_id: "v2",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("create-issue with GITHUB_APP ok");
    assert_eq!(r_issue["number"], 7);
    assert_eq!(mint_seq.load(Ordering::SeqCst), 1, "installation token must be cached across runs");

    // 3. Passthrough reuses token #1 -> gets 401 -> forgets cache!
    let in_pt = json!({ "connectorInstanceId": "c-gh", "method": "GET", "path": "/repos/acme/repo" });
    let err401 = execute(&ConnectorContext {
        component_id: "github.github_api_request",
        version: 1,
        inputs: &in_pt,
        raw_inputs: &in_pt,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-gh-3",
        vertex_id: "v3",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect_err("first pt call gets 401");
    assert_eq!(err401.status, Some(401));
    assert_eq!(mint_seq.load(Ordering::SeqCst), 1);

    // 4. Retry passthrough MUST re-mint token #2 and succeed!
    let r_pt = execute(&ConnectorContext {
        component_id: "github.github_api_request",
        version: 1,
        inputs: &in_pt,
        raw_inputs: &in_pt,
        connection: Some(&conn),
        http_opts: &opts,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-gh-4",
        vertex_id: "v4",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect("retry pt call re-mints and succeeds");
    assert_eq!(r_pt["status"], 200);
    assert_eq!(mint_seq.load(Ordering::SeqCst), 2);

    // Verify wire auth headers
    let reqs = gh_reqs.lock().unwrap();
    let list_req = reqs.iter().find(|r| r.path.starts_with("/installation/repositories")).unwrap();
    assert_eq!(list_req.headers.get("authorization").map(String::as_str), Some("token ghs_inst_tok_1"));
    let pt_reqs: Vec<_> = reqs.iter().filter(|r| r.path == "/repos/acme/repo").collect();
    assert_eq!(pt_reqs[0].headers.get("authorization").map(String::as_str), Some("Bearer ghs_inst_tok_1"));
    assert_eq!(pt_reqs[1].headers.get("authorization").map(String::as_str), Some("Bearer ghs_inst_tok_2"));

    // 5. Redirect from /access_tokens MUST NOT be followed
    let (other_origin, other_reqs) = spawn_mock(|_, _| (200, vec![], json!({ "token": "other" }).to_string())).await;
    let other_loc = format!("{other_origin}/elsewhere");
    let (redir_origin, _) = spawn_mock(move |_, _| {
        (302, vec![("location".into(), other_loc.clone())], String::new())
    })
    .await;
    let opts_redir = make_opts("https://api.github.com", &redir_origin);
    let err_redir = execute(&ConnectorContext {
        component_id: "github.github-list-repos",
        version: 2,
        inputs: &in_list,
        raw_inputs: &in_list,
        connection: Some(&conn),
        http_opts: &opts_redir,
        witness: &witness,
        cancel_rx: None,
        clock: clock.as_ref(),
        flow_run_id: "run-gh-redir",
        vertex_id: "v5",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect_err("redirect must be refused");
    assert_eq!(other_reqs.lock().unwrap().len(), 0);
    assert!(!err_redir.message.contains("BEGIN PRIVATE KEY"));
}

#[tokio::test]
async fn job33_3b_four_passthroughs_accept_oauth2() {
    let (origin, reqs) = spawn_mock(|_, _| {
        (200, vec![("content-type".into(), "application/json".into())], r#"{"ok":true}"#.to_string())
    })
    .await;
    let clock_fn = || "2026-01-01T00:00:00.000Z".to_string();
    let witness = EffectWitness::default();

    let cases: [(&str, u64, &str, &str, &str, &str); 4] = [
        ("airtable.airtable_api_request", 1, "https://api.airtable.com", "AIRTABLE_OAUTH2", "air_oa_1", "Bearer air_oa_1"),
        ("linear.linear_api_request", 1, "https://api.linear.app", "LINEAR_OAUTH2", "lin_oa_2", "Bearer lin_oa_2"),
        ("notion.notion_api_request", 1, "https://api.notion.com", "NOTION_OAUTH2", "not_oa_3", "Bearer not_oa_3"),
        ("monday.monday_api_request", 1, "https://api.monday.com", "MONDAY_OAUTH2", "mon_oa_4", "Bearer mon_oa_4"),
    ];
    for (i, (comp, ver, host, auth_type, tok, expected_auth)) in cases.iter().enumerate() {
        let opts = make_opts(host, &origin);
        let conn = ResolvedConnectorCreds {
            vendor: Some(comp.split('.').next().unwrap().to_string()),
            auth_type: auth_type.to_string(),
            creds: json!({ "accessToken": tok }),
        };
        let inputs = json!({
            "connectorInstanceId": format!("c-{i}"),
            "method": "GET",
            "path": "/v2/test"
        });
        let res = execute(&ConnectorContext {
            component_id: comp,
            version: *ver,
            inputs: &inputs,
            raw_inputs: &inputs,
            connection: Some(&conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock_fn,
            flow_run_id: "run-33-3b",
            vertex_id: "v",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .unwrap_or_else(|e| panic!("{comp} failed with {auth_type}: {e:?}"));
        assert_eq!(res["status"], 200);
        let got = reqs.lock().unwrap()[i].headers.get("authorization").cloned();
        assert_eq!(got.as_deref(), Some(*expected_auth), "{comp} auth header mismatch");
    }
}

#[tokio::test]
async fn job31b2_databricks_mixpanel_discord_redact_before_truncate() {
    // 1. Databricks (MAX_TEXT = 4000)
    let pad_db = "a".repeat(3990);
    let out_db = redact_databricks_secret(&format!("{pad_db}dapiSECRET_SPANNING_4000_CHARS_XYZ"));
    assert!(
        !out_db.contains("dapiSECRET"),
        "databricks secret leaked across truncation boundary: {out_db}"
    );

    // 2. Mixpanel export (mp_fetch_text, cut at 400 chars)
    let pad_mp = "m".repeat(390);
    let mp_body = format!("{pad_mp}Bearer SECRET_MIXPANEL_SPANNING_400_CHARS");
    let (mp_origin, _) = spawn_mock(move |_, _| {
        (400, vec![("content-type".into(), "text/plain".into())], mp_body.clone())
    })
    .await;
    let mp_opts = make_opts("https://data.mixpanel.com", &mp_origin);
    let mp_conn = ResolvedConnectorCreds {
        vendor: Some("mixpanel".to_string()),
        auth_type: "API_KEY".to_string(),
        creds: json!({
            "username": "mp_user",
            "secret": "mp_sec",
            "projectId": "123",
            "region": "us"
        }),
    };
    let mp_in = json!({
        "connectorInstanceId": "c-mp",
        "fromDate": "2026-01-01",
        "toDate": "2026-01-02"
    });
    let witness = EffectWitness::default();
    let clock_fn = || "2026-01-01T00:00:00.000Z".to_string();
    let mp_err = execute(&ConnectorContext {
        component_id: "mixpanel.mixpanel_export_events",
        version: 2,
        inputs: &mp_in,
        raw_inputs: &mp_in,
        connection: Some(&mp_conn),
        http_opts: &mp_opts,
        witness: &witness,
        cancel_rx: None,
        clock: &clock_fn,
        flow_run_id: "run-mp",
        vertex_id: "v",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .unwrap_err();
    assert!(
        mp_err.message.contains("Mixpanel API error: HTTP 400"),
        "expected mp_fetch_text error, got: {}",
        mp_err.message
    );
    assert!(
        !mp_err.message.contains("SECRET_MIXPANEL"),
        "mixpanel secret leaked across 400-char cut: {}",
        mp_err.message
    );

    // 3. Discord webhook (cut at 200 chars)
    let wh_path = "/api/webhooks/123456789/VERY_SECRET_DISCORD_WEBHOOK_TOKEN_SPAN";
    let pad_dc = "d".repeat(185);
    let dc_body = format!("{pad_dc}{wh_path}");
    let (dc_origin, _) = spawn_mock(move |_, _| {
        (400, vec![("content-type".into(), "text/plain".into())], dc_body.clone())
    })
    .await;
    let mut dc_cred = HashMap::new();
    dc_cred.insert("authType".to_string(), "DISCORD_WEBHOOK".to_string());
    dc_cred.insert("webhookUrl".to_string(), format!("https://discord.com{wh_path}"));
    let mut creds_map = HashMap::new();
    creds_map.insert("dc1".to_string(), dc_cred);
    let overrides = kf_engine::engine::TestEndpointOverrides {
        discord_base_url: Some(dc_origin),
        ..Default::default()
    };
    let dc_ctx = R2bStepContext {
        flow_run_id: "run-dc",
        organization_id: "org-1",
        vertex_id: "v",
        creds: &creds_map,
        witness: &witness,
        allow_insecure_http: true,
        allow_private_ips: true,
        extra_ca_cert_der: None,
        cancel_rx: None,
        write_guard: None,
        credential_resolver: None,
        effect_scope: None,
        test_endpoint_overrides: Some(&overrides),
    };
    let dc_err = run_discord_message(
        &json!({ "content": "hi", "discordConnection": "dc1" }),
        &dc_ctx,
    )
    .await
    .unwrap_err();
    assert!(
        dc_err.message.contains("Discord webhook failed: 400"),
        "expected discord HTTP error, got: {}",
        dc_err.message
    );
    assert!(
        !dc_err.message.contains("VERY_SECRET_DISCORD"),
        "discord webhook path leaked across 200-char cut: {}",
        dc_err.message
    );
}
