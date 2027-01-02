//! R4 Group G17 Vendor 2 — ADP replay & HMAC-v2 cryptographic tests (2 actions, 36 cases).
//!
//! - Replays all 32 recorded `adp.adp_api_request` cases and 4 `adp.adp_tools` cases.
//! - Independently verifies `X-Internal-Signature` (HMAC-SHA256 v2) on ALL Node recorded
//!   requests AND ALL Rust wire requests.
//! - Verifies all 29 tile groups in `adp.adp_tools`, `repeatSafety`, and `retryOnFail` safety
//!   when svc responds with `X-KF-Adp-Reached: maybe`.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use kf_engine::connectors::registry::{execute, repeat_safety, ConnectorContext};
use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::input_schema::{apply_default_inputs, validate_step_inputs_with_exempt};
use kf_engine::repeat_safety::RepeatSafety;
use kf_engine::runtime_services::ResolvedConnectorCreds;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type HmacSha256 = Hmac<Sha256>;

const FIXED_CLOCK: &str = "2026-01-01T00:00:00.000Z";
const TEST_SVC_URL: &str = "https://svc.internal.test";
const TEST_SVC_TOKEN: &str = "svc-internal-token-invented-0001";

fn verify_hmac_v2(
    secret: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), String> {
    let find = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let ver = find("x-internal-sig-version").ok_or("missing x-internal-sig-version")?;
    if ver != "2" {
        return Err(format!("expected sig version 2, got {ver}"));
    }
    let ts = find("x-internal-timestamp").ok_or("missing x-internal-timestamp")?;
    let nonce = find("x-internal-nonce").ok_or("missing x-internal-nonce")?;
    let sig = find("x-internal-signature").ok_or("missing x-internal-signature")?;
    let body_hash = hex::encode(Sha256::digest(body));
    let canonical = format!("{}\n{path}\n{ts}\n{nonce}\n{body_hash}", method.to_ascii_uppercase());
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(canonical.as_bytes());
    let expected = hex::encode(mac.finalize().into_bytes());
    if sig != expected {
        return Err(format!("HMAC mismatch: got={sig} expected={expected}"));
    }
    Ok(())
}

async fn spawn_queue_mock(
    answers: Vec<Value>,
) -> (
    u16,
    Arc<Mutex<Vec<(String, String, Vec<(String, String)>, Vec<u8>)>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);
    let queue = Arc::new(Mutex::new(VecDeque::from(answers)));
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap_c = Arc::clone(&cap_c);
            let queue = Arc::clone(&queue);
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
                cap_c
                    .lock()
                    .unwrap()
                    .push((method, target, hdrs, body));

                let ans = queue.lock().unwrap().pop_front();
                let Some(ans) = ans else {
                    let _ = sock.shutdown().await;
                    return;
                };
                if ans.get("networkError").is_some() {
                    // Drop socket immediately without response (ECONNRESET / socket hang up).
                    let _ = sock.shutdown().await;
                    return;
                }
                let status = ans["status"].as_u64().unwrap_or(200) as u16;
                let rbody = ans
                    .get("bodyBase64")
                    .and_then(Value::as_str)
                    .and_then(|b| B64_STD.decode(b).ok())
                    .unwrap_or_default();
                let mut resp = format!("HTTP/1.1 {status} Status\r\n");
                if let Some(rh) = ans.get("headers").and_then(Value::as_array) {
                    for pair in rh {
                        if let (Some(k), Some(v)) = (pair[0].as_str(), pair[1].as_str()) {
                            resp.push_str(&format!("{k}: {v}\r\n"));
                        }
                    }
                }
                resp.push_str(&format!(
                    "content-length: {}\r\nconnection: close\r\n\r\n",
                    rbody.len()
                ));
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
fn r4_g17_adp_all_36_recorded_cases_and_hmac_v2_match_node() {
    let prev_url = std::env::var("SVC_INTERNAL_URL").ok();
    let prev_tok = std::env::var("SVC_INTERNAL_TOKEN").ok();
    unsafe {
        std::env::set_var("SVC_INTERNAL_URL", TEST_SVC_URL);
        std::env::set_var("SVC_INTERNAL_TOKEN", TEST_SVC_TOKEN);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("recordings")
            .join("g17");
        let files = ["adp.adp_api_request.json", "adp.adp_tools.json"];
        let witness = EffectWitness::default();
        let clock = || FIXED_CLOCK.to_string();

        let mut total = 0usize;
        let mut node_hmac_ok = 0usize;
        let mut rust_hmac_ok = 0usize;

        for fname in files {
            let doc: Value =
                serde_json::from_slice(&std::fs::read(dir.join(fname)).unwrap()).unwrap();
            let comp = doc["component"].as_str().unwrap();
            let ver = doc["version"].as_u64().unwrap();

            for case in doc["cases"].as_array().unwrap() {
                total += 1;
                let cname = case["name"].as_str().unwrap();
                let raw_in: Value =
                    serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
                let raw_in = apply_default_inputs(comp, &raw_in);
                let exp_status = case["outcome"]["status"].as_str().unwrap();

                let validated =
                    match validate_step_inputs_with_exempt(comp, Some(ver), &raw_in, None) {
                        Ok(v) => v,
                        Err(e) => {
                            assert_eq!(
                                exp_status, "error",
                                "{comp}::{cname} unexpected validation error: {e:?}"
                            );
                            let exp_code = case["outcome"]["error"]["code"].as_str().unwrap_or("");
                            assert_eq!(exp_code, "ENGINE_VALIDATION_FAILED", "{comp}::{cname}");
                            continue;
                        }
                    };

                // Verify HMAC-v2 on every Node recorded request.
                let exp_reqs = case["requests"].as_array().cloned().unwrap_or_default();
                for (i, er) in exp_reqs.iter().enumerate() {
                    let u = url::Url::parse(er["url"].as_str().unwrap()).unwrap();
                    let hdrs: Vec<(String, String)> = er["headers"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|h| {
                            (
                                h[0].as_str().unwrap().to_string(),
                                h[1].as_str().unwrap().to_string(),
                            )
                        })
                        .collect();
                    let body = er
                        .get("bodyBase64")
                        .and_then(Value::as_str)
                        .and_then(|b| B64_STD.decode(b).ok())
                        .unwrap_or_default();
                    verify_hmac_v2(
                        TEST_SVC_TOKEN,
                        er["method"].as_str().unwrap(),
                        u.path(),
                        &hdrs,
                        &body,
                    )
                    .unwrap_or_else(|e| panic!("Node HMAC failed {comp}::{cname}[{i}]: {e}"));
                    node_hmac_ok += 1;
                }

                let answers = case["preparedAnswers"].as_array().cloned().unwrap_or_default();
                let (port, cap, srv) = spawn_queue_mock(answers).await;
                let mut opts = HttpGuardOptions {
                    timeout: Duration::from_secs(5),
                    test_block_unrewritten_origins: true,
                    ..Default::default()
                };
                opts.test_origin_rewrites
                    .insert(TEST_SVC_URL.into(), format!("http://127.0.0.1:{port}"));

                let conn = ResolvedConnectorCreds {
                    vendor: Some("adp".into()),
                    auth_type: case["connection"]["authType"].as_str().unwrap().into(),
                    creds: case["connection"]["creds"].clone(),
                };
                let res = execute(&ConnectorContext {
                    component_id: comp,
                    version: ver,
                    inputs: &validated,
                    raw_inputs: &raw_in,
                    connection: Some(&conn),
                    http_opts: &opts,
                    witness: &witness,
                    cancel_rx: None,
                    clock: &clock,
                    flow_run_id: "run-rec",
                    vertex_id: "v1",
                    loop_iteration_path: None,
                    idempotency_scope: None,
                    instant_rate_limit_sleep: true,
                })
                .await;
                srv.abort();

                // Verify request count, path, body, and HMAC-v2 on every Rust wire request.
                let got_reqs = cap.lock().unwrap();
                assert_eq!(
                    got_reqs.len(),
                    exp_reqs.len(),
                    "{comp}::{cname} request count mismatch"
                );
                for (i, ((gm, gt, gh, gb), er)) in
                    got_reqs.iter().zip(exp_reqs.iter()).enumerate()
                {
                    let eu = url::Url::parse(er["url"].as_str().unwrap()).unwrap();
                    assert_eq!(gm, er["method"].as_str().unwrap(), "{comp}::{cname}[{i}] method");
                    assert_eq!(gt, eu.path(), "{comp}::{cname}[{i}] path");
                    let eb = er
                        .get("bodyBase64")
                        .and_then(Value::as_str)
                        .and_then(|b| B64_STD.decode(b).ok())
                        .unwrap_or_default();
                    assert_eq!(
                        gb,
                        &eb,
                        "{comp}::{cname}[{i}] body mismatch: got={} exp={}",
                        String::from_utf8_lossy(gb),
                        String::from_utf8_lossy(&eb)
                    );
                    verify_hmac_v2(TEST_SVC_TOKEN, gm, gt, gh, gb)
                        .unwrap_or_else(|e| panic!("Rust HMAC failed {comp}::{cname}[{i}]: {e}"));
                    rust_hmac_ok += 1;
                }
                drop(got_reqs);

                if exp_status == "ok" {
                    let got = res.unwrap_or_else(|e| panic!("{comp}::{cname} failed: {e:?}"));
                    let exp: Value =
                        serde_json::from_str(case["outcome"]["output"].as_str().unwrap()).unwrap();
                    assert_eq!(got, exp, "{comp}::{cname} output mismatch");
                } else {
                    let err = res.expect_err(&format!("{comp}::{cname} must fail"));
                    let ee = &case["outcome"]["error"];
                    let exp_code = ee["code"].as_str().unwrap_or("");
                    assert_eq!(err.code, exp_code, "{comp}::{cname} code mismatch: {err:?}");
                    let exp_msg = ee["message"].as_str().unwrap_or("");
                    if cname == "vendor_proxy_network_error" {
                        // Exact transport phrasing varies between Node undici and hyper on raw TCP reset.
                        assert!(
                            err.message.contains("ADP proxy: network error calling svc —")
                                && err.message.contains(
                                    "The change may have been carried out at ADP: check there before you run this again."
                                ),
                            "{comp}::{cname} msg: {}",
                            err.message
                        );
                    } else {
                        assert_eq!(err.message, exp_msg, "{comp}::{cname} message mismatch");
                    }
                    if let Some(er) = ee.get("retryable").and_then(Value::as_bool) {
                        assert_eq!(err.retryable, er, "{comp}::{cname} retryable mismatch");
                    }
                }
            }
        }

        // Verify repeatSafety and retryOnFail never repeats X-KF-Adp-Reached: maybe writes.
        assert_eq!(
            repeat_safety("adp.adp_api_request", &json!({ "method": "GET" })),
            RepeatSafety::ReadOnly
        );
        assert_eq!(
            repeat_safety("adp.adp_api_request", &json!({ "method": "POST" })),
            RepeatSafety::Unsafe
        );
        assert_eq!(
            repeat_safety("adp.adp_api_request", &json!({ "method": "DELETE" })),
            RepeatSafety::Unsafe
        );
        assert_eq!(
            repeat_safety("adp.adp_tools", &json!({})),
            RepeatSafety::ReadOnly
        );

        let (port, cap, srv) = spawn_queue_mock(vec![json!({
            "status": 500,
            "headers": [["content-type", "application/json"], ["x-kf-adp-reached", "maybe"]],
            "bodyBase64": B64_STD.encode(b"{}")
        })])
        .await;
        let mut rw = HashMap::new();
        rw.insert(TEST_SVC_URL.into(), format!("http://127.0.0.1:{port}"));
        let eopts = EngineOptions {
            clock: Arc::new(|| FIXED_CLOCK.to_string()),
            test_origin_rewrites: rw,
            collect_events: true,
            ..Default::default()
        };
        let conn_id = "11111111-1111-4111-8111-111111111111";
        let snap: RunSnapshot = serde_json::from_value(json!({
            "runId": "g17-adp-once",
            "creds": { conn_id: { "authType": "ADP_MTLS_OAUTH" } },
            "nodes": [{
                "id": "v1",
                "componentId": "adp.adp_api_request",
                "componentVersion": 4,
                "data": {
                    "connectorInstanceId": conn_id,
                    "endpoint": "Workers",
                    "method": "POST",
                    "body": [{ "key": "a", "value": 1 }],
                    "errorPolicy": { "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0, "onError": "stop" }
                }
            }],
            "edges": []
        }))
        .unwrap();
        let res = execute_run(&snap, &HashMap::new(), &eopts).await;
        srv.abort();
        assert_eq!(res.status, "FAILED");
        assert_eq!(cap.lock().unwrap().len(), 1, "POST maybe-reached must send 1 request only");
        assert_eq!(
            res.events.iter().filter(|e| e.event_type == "vertex-retrying").count(),
            0
        );

        // Job 16(a) & 16(b): ADP inner status reported to effect_scope + GET with _method=POST.
        let retry_cases: Vec<(&str, &str, Value, u16, Value, usize, bool)> = vec![
            (
                "GET inner ADP 503",
                "GET",
                json!({}),
                200,
                json!({"statusCode": 503, "body": {"err": "down"}}),
                3,
                false,
            ),
            (
                "GET inner ADP 429",
                "GET",
                json!({}),
                200,
                json!({"statusCode": 429, "body": {"err": "rate"}}),
                3,
                false,
            ),
            (
                "POST inner ADP 429",
                "POST",
                json!({}),
                200,
                json!({"statusCode": 429, "body": {"err": "rate"}}),
                3,
                false,
            ),
            (
                "POST inner ADP 503",
                "POST",
                json!({}),
                200,
                json!({"statusCode": 503, "body": {"err": "down"}}),
                1,
                false,
            ),
            (
                "POST outer svc 400 (no X-KF-Adp-Reached)",
                "POST",
                json!({}),
                400,
                json!({"error": "bad"}),
                1,
                true,
            ),
            (
                "GET _method=POST inner ADP 503",
                "GET",
                json!({"_method": "POST"}),
                200,
                json!({"statusCode": 503, "body": {"err": "down"}}),
                1,
                false,
            ),
            (
                "GET _method=POST outer svc 500 (no X-KF-Adp-Reached)",
                "GET",
                json!({"_method": "POST"}),
                500,
                json!({"error": "crash"}),
                1,
                true,
            ),
        ];
        for (label, method, qp, outer_status, body_val, exp_reqs, expect_maybe_msg) in retry_cases {
            let body_b64 = B64_STD.encode(serde_json::to_vec(&body_val).unwrap());
            let answers = vec![
                json!({"status": outer_status, "headers": [], "bodyBase64": body_b64}),
                json!({"status": outer_status, "headers": [], "bodyBase64": body_b64}),
                json!({"status": outer_status, "headers": [], "bodyBase64": body_b64}),
            ];
            let (port, cap, srv) = spawn_queue_mock(answers).await;
            let mut ropts = EngineOptions {
                clock: Arc::new(|| FIXED_CLOCK.to_string()),
                collect_events: true,
                ..Default::default()
            };
            ropts
                .test_origin_rewrites
                .insert(TEST_SVC_URL.into(), format!("http://127.0.0.1:{port}"));
            let mut data = json!({
                "connectorInstanceId": conn_id,
                "endpoint": "Workers",
                "method": method,
                "raise_on_status": true,
                "result_mode": "Top 20",
                "timeout": 5,
                "errorPolicy": { "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0, "onError": "stop" }
            });
            if !qp.as_object().unwrap().is_empty() {
                data.as_object_mut()
                    .unwrap()
                    .insert("query_params".to_string(), qp);
            }
            let rsnap: RunSnapshot = serde_json::from_value(json!({
                "runId": format!("run-adp-16-{label}"),
                "creds": { conn_id: { "authType": "ADP_MTLS_OAUTH" } },
                "nodes": [{
                    "id": "v1",
                    "componentId": "adp.adp_api_request",
                    "componentVersion": 4,
                    "data": data
                }],
                "edges": []
            }))
            .unwrap();
            let rres = execute_run(&rsnap, &HashMap::new(), &ropts).await;
            srv.abort();
            assert_eq!(rres.status, "FAILED", "{label}");
            assert_eq!(
                cap.lock().unwrap().len(),
                exp_reqs,
                "{label}: request count mismatch (failures={:?})",
                rres.failures
            );
            if expect_maybe_msg {
                assert!(
                    rres.failures[0]
                        .message
                        .contains("may have been carried out at ADP"),
                    "{label}: expected maybe-done message, got: {}",
                    rres.failures[0].message
                );
            }
        }

        // Verify all 29 tile groups load cleanly in adp.adp_tools.
        let cat_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("kf-engine")
            .join("data")
            .join("adp_tools_catalog.json");
        let cat: Value = serde_json::from_slice(&std::fs::read(cat_path).unwrap()).unwrap();
        let all_tiles: Vec<Value> = cat
            .as_object()
            .unwrap()
            .keys()
            .map(|k| json!(k))
            .collect();
        assert_eq!(all_tiles.len(), 29);
        let inputs = json!({
            "connectorInstanceId": conn_id,
            "tiles": all_tiles,
            "raise_on_status": false
        });
        let out = execute(&ConnectorContext {
            component_id: "adp.adp_tools",
            version: 1,
            inputs: &inputs,
            raw_inputs: &inputs,
            connection: None,
            http_opts: &HttpGuardOptions::default(),
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r-tools",
            vertex_id: "v-tools",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        })
        .await
        .expect("all 29 tile groups must load");
        assert_eq!(out["tools"].as_array().unwrap().len(), 63);
        assert!(out["status"]
            .as_str()
            .unwrap()
            .contains("63 ADP tool descriptor(s) from 29 tile group(s)"));

        println!(
            "R4 G17 adp: matched {total}/36 recorded cases (HMAC-v2 node={node_hmac_ok} rust={rust_hmac_ok}, tiles=29/63)"
        );
        assert_eq!(total, 36);
        assert_eq!(node_hmac_ok, rust_hmac_ok);
    });

    unsafe {
        match prev_url {
            Some(v) => std::env::set_var("SVC_INTERNAL_URL", v),
            None => std::env::remove_var("SVC_INTERNAL_URL"),
        }
        match prev_tok {
            Some(v) => std::env::set_var("SVC_INTERNAL_TOKEN", v),
            None => std::env::remove_var("SVC_INTERNAL_TOKEN"),
        }
    }
}
