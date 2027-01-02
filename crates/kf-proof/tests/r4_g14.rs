//! R4 Group G14 replay proof test (8 AWS vendors, 26 actions).

use kf_engine::repeat_safety::RepeatSafety;

#[test]
fn r4_g14_all_actions_match_recordings() {
    let summary = kf_proof::recording_replay::assert_group_matches_recordings("g14");
    assert_eq!(summary.steps, 26, "expected 26 G14 actions");
}

#[test]
fn r4_g14_static_repeat_safety_matches_node() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("recordings")
        .join("g14");
    let (mut checked, mut different) = (0usize, 0usize);
    for entry in std::fs::read_dir(dir).unwrap() {
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
        let want = doc["repeatSafety"].as_str().unwrap();
        if want == "dynamic" || doc["kind"] == "TRIGGER" {
            continue;
        }
        checked += 1;
        let got = match kf_engine::connectors::registry::repeat_safety(
            doc["component"].as_str().unwrap(),
            &serde_json::json!({}),
        ) {
            RepeatSafety::ReadOnly => "read-only",
            RepeatSafety::Idempotent => "idempotent",
            RepeatSafety::IdempotentForMinutes => "idempotent-for-minutes",
            RepeatSafety::Unsafe => "unsafe",
        };
        if got != want {
            different += 1;
            println!(
                "REPEAT {} node={want} rust={got}",
                doc["component"].as_str().unwrap()
            );
        }
    }
    println!("REPEAT g14 checked={checked} different={different}");
    assert_eq!(different, 0, "G14 static repeatSafety had {different} mismatches");
}

#[test]
fn r4_g14_independent_sigv4_verifier_matches_node_recordings() {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine as _;

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("recordings")
        .join("g14");
    let mut checked = 0usize;
    let mut failed = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
        let comp = doc["component"].as_str().unwrap_or("");
        for case in doc["cases"].as_array().unwrap() {
            let cname = case["name"].as_str().unwrap_or("");
            let secret = case["connection"]["creds"]["secretAccessKey"]
                .as_str()
                .unwrap_or("");
            for (i, req) in case["requests"].as_array().into_iter().flatten().enumerate() {
                let hdrs: Vec<(String, String)> = req["headers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|p| {
                        let a = p.as_array()?;
                        Some((a.first()?.as_str()?.to_string(), a.get(1)?.as_str()?.to_string()))
                    })
                    .collect();
                let is_sigv4 = hdrs
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v.starts_with("AWS4-HMAC-SHA256 "));
                if !is_sigv4 {
                    continue;
                }
                let u = url::Url::parse(req["url"].as_str().unwrap()).unwrap();
                let host = match u.port() {
                    Some(p) => format!("{}:{p}", u.host_str().unwrap_or("")),
                    None => u.host_str().unwrap_or("").to_string(),
                };
                let target = match u.query() {
                    Some(q) => format!("{}?{q}", u.path()),
                    None => u.path().to_string(),
                };
                let body = req["bodyBase64"]
                    .as_str()
                    .and_then(|b| B64_STD.decode(b).ok())
                    .unwrap_or_default();
                checked += 1;
                if let Err(e) = kf_proof::wire_signatures::verify_aws_sigv4(
                    req["method"].as_str().unwrap(),
                    &target,
                    Some(&host),
                    &hdrs,
                    &body,
                    secret,
                ) {
                    failed.push(format!("{comp}::{cname}[{i}]: {e}"));
                }
            }
        }
    }
    println!("NODE G14 SigV4 verified: checked={checked} failed={}", failed.len());
    assert!(checked > 400, "expected > 400 SigV4 requests, got {checked}");
    assert!(failed.is_empty(), "Node SigV4 verification failures: {failed:?}");
}

#[test]
fn r4_g14_s3_upload_content_type_latin1_and_invalid_rejected() {
    use kf_engine::connectors::registry::{execute, ConnectorContext};
    use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
    use kf_engine::runtime_services::ResolvedConnectorCreds;
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured: Arc<Mutex<Vec<(String, Vec<(String, String)>, Vec<u8>)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let cap_c = Arc::clone(&captured);
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let cap_c = Arc::clone(&cap_c);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p;
                        }
                    };
                    // Header bytes are Latin-1 on the wire, as from Node.
                    let head: String = buf[..end].iter().map(|b| char::from(*b)).collect();
                    let mut lines = head.split("\r\n");
                    let target = lines.next().unwrap().split_whitespace().nth(1).unwrap().to_string();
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
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(cl);
                    cap_c.lock().unwrap().push((target, hdrs, body));
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\netag: \"e1\"\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .await;
                });
            }
        });

        let mut http_opts = HttpGuardOptions {
            timeout: std::time::Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            ..Default::default()
        };
        http_opts.test_origin_rewrites.insert(
            "https://my-bucket.s3.us-east-1.amazonaws.com".to_string(),
            format!("http://127.0.0.1:{port}"),
        );
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "S3_ACCESS_KEY".to_string(),
            creds: json!({
                "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
                "secretAccessKey": secret,
                "region": "us-east-1",
                "bucket": "my-bucket"
            }),
        };
        let witness = EffectWitness::default();
        let clock = || "2026-01-01T00:00:00.000Z".to_string();

        // 1. Latin-1 `é` is accepted and passes independent SigV4 wire verification.
        let ok_inputs = json!({
            "key": "a.txt",
            "contentType": "text/plain; name=café",
            "file": { "handleType": "file", "bytes": "aGkh", "filename": "a.txt", "mimeType": "text/plain", "sizeBytes": 3 }
        });
        let ctx = ConnectorContext {
            component_id: "s3.s3_upload",
            version: 1,
            inputs: &ok_inputs,
            raw_inputs: &ok_inputs,
            connection: Some(&conn),
            http_opts: &http_opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: true,
        };
        execute(&ctx).await.expect("Latin-1 contentType should succeed");
        {
            let reqs = captured.lock().unwrap();
            assert_eq!(reqs.len(), 1);
            let (target, hdrs, body) = &reqs[0];
            let ct = hdrs.iter().find(|(k, _)| k == "content-type").unwrap().1.as_str();
            assert_eq!(ct, "text/plain; name=café");
            kf_proof::wire_signatures::verify_aws_sigv4(
                "PUT",
                target,
                Some("my-bucket.s3.us-east-1.amazonaws.com"),
                hdrs,
                body,
                secret,
            )
            .expect("Latin-1 SigV4 should verify");
        }

        // 2. CRLF and >U+00FF contentType are rejected cleanly with "Invalid contentType" and 0 requests.
        for bad_ct in ["text/plain\r\nX-Inject: 1", "text/plain\nline2", "text/plain; x=🚀"] {
            let before = captured.lock().unwrap().len();
            let bad_inputs = json!({
                "key": "a.txt",
                "contentType": bad_ct,
                "file": { "handleType": "file", "bytes": "aGkh", "filename": "a.txt", "mimeType": "text/plain", "sizeBytes": 3 }
            });
            let ctx = ConnectorContext {
                component_id: "s3.s3_upload",
                version: 1,
                inputs: &bad_inputs,
                raw_inputs: &bad_inputs,
                connection: Some(&conn),
                http_opts: &http_opts,
                witness: &witness,
                cancel_rx: None,
                clock: &clock,
                flow_run_id: "r1",
                vertex_id: "v1",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            };
            let err = execute(&ctx).await.expect_err("invalid contentType must fail");
            assert_eq!(err.code, "CONNECTOR_API_ERROR");
            assert!(err.message.contains("Invalid contentType"), "got: {}", err.message);
            assert_eq!(captured.lock().unwrap().len(), before, "0 requests may be sent for {bad_ct:?}");
        }
        srv.abort();
    });
}

/// Job 15: Replay real Node AWS 400 throttling recordings (`g14-throttle-400.json`) across all 8 services.
#[test]
fn r4_g14_aws_400_throttling_matches_node_recordings() {
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use base64::Engine as _;
    use kf_engine::connectors::registry::{execute, ConnectorContext};
    use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
    use kf_engine::input_schema::{apply_default_inputs, validate_step_inputs_with_exempt};
    use kf_engine::runtime_services::ResolvedConnectorCreds;
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("recordings")
        .join("g14-throttle-400.json");
    let doc: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let cases = doc["cases"].as_array().unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        for case in cases {
            let comp = case["component"].as_str().unwrap();
            let ver = kf_engine::connectors::registry::component_version(comp).unwrap_or(1);
            let cname = case["name"].as_str().unwrap();
            let raw_inputs: Value =
                serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
            let raw_inputs = apply_default_inputs(comp, &raw_inputs);
            let validated =
                validate_step_inputs_with_exempt(comp, Some(ver), &raw_inputs, None).unwrap();
            let conn = ResolvedConnectorCreds {
                vendor: None,
                auth_type: case["connection"]["authType"].as_str().unwrap().to_string(),
                creds: case["connection"]["creds"].clone(),
            };
            let answers = case["preparedAnswers"].as_array().cloned().unwrap_or_default();
            let exp_reqs = case["requests"].as_array().unwrap();

            let q = Arc::new(Mutex::new(std::collections::VecDeque::from(answers)));
            let req_count = Arc::new(Mutex::new(0usize));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let q_c = Arc::clone(&q);
            let rc_c = Arc::clone(&req_count);
            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let q_c = Arc::clone(&q_c);
                    let rc_c = Arc::clone(&rc_c);
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let end = loop {
                            let n = sock.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break p;
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).to_string();
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                            })
                            .unwrap_or(0);
                        while buf.len() < end + 4 + cl {
                            let n = sock.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        *rc_c.lock().unwrap() += 1;
                        let ans = q_c.lock().unwrap().pop_front().unwrap_or_else(|| json!({"status": 500, "headers": [], "bodyBase64": ""}));
                        let status = ans["status"].as_u64().unwrap_or(500) as u16;
                        let body = ans["bodyBase64"]
                            .as_str()
                            .and_then(|b| B64_STD.decode(b).ok())
                            .unwrap_or_default();
                        let mut resp = format!("HTTP/1.1 {status} Status\r\n");
                        for h in ans["headers"].as_array().into_iter().flatten() {
                            let a = h.as_array().unwrap();
                            resp.push_str(&format!("{}: {}\r\n", a[0].as_str().unwrap(), a[1].as_str().unwrap()));
                        }
                        resp.push_str("connection: close\r\n\r\n");
                        let _ = sock.write_all(resp.as_bytes()).await;
                        if !body.is_empty() {
                            let _ = sock.write_all(&body).await;
                        }
                    });
                }
            });

            let mut http_opts = HttpGuardOptions {
                timeout: Duration::from_secs(5),
                test_block_unrewritten_origins: true,
                ..Default::default()
            };
            for r in exp_reqs {
                if let Ok(u) = url::Url::parse(r["url"].as_str().unwrap()) {
                    let orig = format!("{}://{}", u.scheme(), u.host_str().unwrap());
                    http_opts.test_origin_rewrites.insert(orig, format!("http://127.0.0.1:{port}"));
                }
            }
            let witness = EffectWitness::default();
            let clock = || "2026-01-01T00:00:00.000Z".to_string();
            let ctx = ConnectorContext {
                component_id: comp,
                version: ver,
                inputs: &validated,
                raw_inputs: &raw_inputs,
                connection: Some(&conn),
                http_opts: &http_opts,
                witness: &witness,
                cancel_rx: None,
                clock: &clock,
                flow_run_id: "r1",
                vertex_id: "v1",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            };
            let res = execute(&ctx).await;
            srv.abort();

            let got_reqs = *req_count.lock().unwrap();
            assert_eq!(got_reqs, exp_reqs.len(), "{comp}::{cname}: req count mismatch");
            let exp_status = case["outcome"]["status"].as_str().unwrap();
            if exp_status == "ok" {
                let got_out = res.unwrap_or_else(|e| panic!("{comp}::{cname} failed: {e:?}"));
                let exp_out: Value = serde_json::from_str(case["outcome"]["output"].as_str().unwrap()).unwrap();
                assert_eq!(got_out, exp_out, "{comp}::{cname}: output mismatch");
            } else {
                let err = res.expect_err(&format!("{comp}::{cname} should error"));
                let exp_err = &case["outcome"]["error"];
                assert_eq!(err.code, exp_err["code"].as_str().unwrap(), "{comp}::{cname}: code mismatch");
                assert_eq!(err.retryable, exp_err["retryable"].as_bool().unwrap(), "{comp}::{cname}: retryable mismatch");
            }
        }
        println!("G14 AWS 400 throttling replay: {} cases matched Node", cases.len());
    });
}

/// Job 15: Verify growing backoff timing, `Retry-After`, cancel-during-wait, and single-POST on `retryOnlyWhenThrottled`.
#[test]
fn r4_g14_backoff_timing_cancel_and_single_post() {
    use kf_engine::connectors::registry::{execute, ConnectorContext};
    use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
    use kf_engine::runtime_services::ResolvedConnectorCreds;
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let spawn = |mode: &'static str| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let times: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));
            let tc = Arc::clone(&times);
            let h = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let tc = Arc::clone(&tc);
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let end = loop {
                            let n = sock.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break p;
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).to_string();
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                            })
                            .unwrap_or(0);
                        while buf.len() < end + 4 + cl {
                            let n = sock.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let n = {
                            let mut g = tc.lock().unwrap();
                            g.push(Instant::now());
                            g.len()
                        };
                        if mode == "drop" {
                            drop(sock);
                            return;
                        }
                        let (status, extra_hdr, body) = match mode {
                            "growing_400" => {
                                if n < 3 {
                                    (400, "", r#"{"__type":"ProvisionedThroughputExceededException","message":"slow down"}"#)
                                } else {
                                    (200, "", r#"{"Item":{"id":{"S":"1"}}}"#)
                                }
                            }
                            "retry_after_cancel" => (400, "retry-after: 5\r\n", r#"{"__type":"ThrottlingException","message":"slow down"}"#),
                            "500" => (500, "", r#"{"__type":"InternalFailure","message":"boom"}"#),
                            _ => (500, "", r#"{}"#),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} Status\r\ncontent-type: application/x-amz-json-1.0\r\n{extra_hdr}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });
            (port, times, h)
        };

        let conn = ResolvedConnectorCreds {
            vendor: None,
            auth_type: "AWS_ACCESS_KEY".to_string(),
            creds: json!({
                "accessKeyId": "AKIDEXAMPLE",
                "secretAccessKey": "invented_aws_secret_key_0000000000000001",
                "region": "us-east-1"
            }),
        };
        let witness = EffectWitness::default();
        let clock = || "2026-01-01T00:00:00.000Z".to_string();

        // 1. Growing wait on DynamoDB 400 throttling (divisor=10, jitter=1.0 -> 50ms then 100ms).
        let (port, times, h) = spawn("growing_400").await;
        let mut opts = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            retry_delay_divisor: Some(10),
            test_retry_jitter_override: Some(1.0),
            ..Default::default()
        };
        opts.test_origin_rewrites.insert("https://dynamodb.us-east-1.amazonaws.com".into(), format!("http://127.0.0.1:{port}"));
        let inp = json!({ "tableName": "tbl", "key": "{\"id\":\"1\"}" });
        execute(&ConnectorContext {
            component_id: "aws-dynamodb.aws_dynamodb_get_item",
            version: 1,
            inputs: &inp,
            raw_inputs: &inp,
            connection: Some(&conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: None,
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v1",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        })
        .await
        .expect("ddb 400 throttling should succeed on attempt 3");
        h.abort();
        let ts = times.lock().unwrap().clone();
        assert_eq!(ts.len(), 3);
        let d1 = ts[1] - ts[0];
        let d2 = ts[2] - ts[1];
        assert!(d1 >= Duration::from_millis(35), "first wait too short: {d1:?}");
        assert!(d2 >= Duration::from_millis(75), "second wait too short: {d2:?}");
        assert!(d2 > d1, "waits must grow: d1={d1:?} d2={d2:?}");

        // 2. Cancel during 5s `retry-after` wait exits immediately (< 250ms) with 1 request.
        let (port, times, h) = spawn("retry_after_cancel").await;
        let mut opts = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            ..Default::default()
        };
        opts.test_origin_rewrites.insert("https://dynamodb.us-east-1.amazonaws.com".into(), format!("http://127.0.0.1:{port}"));
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = tx.send(true);
        });
        let start = Instant::now();
        let err = execute(&ConnectorContext {
            component_id: "aws-dynamodb.aws_dynamodb_get_item",
            version: 1,
            inputs: &inp,
            raw_inputs: &inp,
            connection: Some(&conn),
            http_opts: &opts,
            witness: &witness,
            cancel_rx: Some(rx),
            clock: &clock,
            flow_run_id: "r1",
            vertex_id: "v2",
            loop_iteration_path: None,
            idempotency_scope: None,
            instant_rate_limit_sleep: false,
        })
        .await
        .expect_err("cancel during wait must error");
        let elapsed = start.elapsed();
        h.abort();
        assert_eq!(times.lock().unwrap().len(), 1);
        assert!(elapsed < Duration::from_millis(250), "cancel took too long: {elapsed:?}");
        assert!(err.message.to_lowercase().contains("cancel"), "unexpected err: {err:?}");

        // 3. `retryOnlyWhenThrottled` sends exactly 1 POST on 500 and on dropped connection.
        let kin_inp = json!({ "streamName": "orders", "partitionKey": "pk-1", "data": "{\"ok\":true}" });
        for mode in ["500", "drop"] {
            let (port, times, h) = spawn(mode).await;
            let mut opts = HttpGuardOptions {
                timeout: Duration::from_secs(5),
                test_block_unrewritten_origins: true,
                ..Default::default()
            };
            opts.test_origin_rewrites.insert("https://kinesis.us-east-1.amazonaws.com".into(), format!("http://127.0.0.1:{port}"));
            let _ = execute(&ConnectorContext {
                component_id: "aws-kinesis.aws_kinesis_put_record",
                version: 1,
                inputs: &kin_inp,
                raw_inputs: &kin_inp,
                connection: Some(&conn),
                http_opts: &opts,
                witness: &witness,
                cancel_rx: None,
                clock: &clock,
                flow_run_id: "r1",
                vertex_id: "v3",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: false,
            })
            .await
            .expect_err("500/drop must fail");
            h.abort();
            assert_eq!(times.lock().unwrap().len(), 1, "kinesis_put_record ({mode}) MUST send exactly 1 POST");
        }
    });
}

#[test]
fn job25_dynamo_put_item_deep_json_sends_value_without_null() {
    use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot};
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    rt.block_on(async {
        for n in [70usize, 100usize] {
            let captured = Arc::new(Mutex::new(String::new()));
            let cap_c = Arc::clone(&captured);
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = l.local_addr().unwrap().port();
            let srv = tokio::spawn(async move {
                let Ok((mut s, _)) = l.accept().await else { return };
                let mut all = Vec::new();
                let mut x = [0u8; 8192];
                let head_end = loop {
                    let k = s.read(&mut x).await.unwrap_or(0);
                    if k == 0 {
                        return;
                    }
                    all.extend_from_slice(&x[..k]);
                    if let Some(p) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p;
                    }
                };
                let head = String::from_utf8_lossy(&all[..head_end]).into_owned();
                let cl: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                    })
                    .unwrap_or(0);
                while all.len() < head_end + 4 + cl {
                    let k = s.read(&mut x).await.unwrap_or(0);
                    if k == 0 {
                        break;
                    }
                    all.extend_from_slice(&x[..k]);
                }
                *cap_c.lock().unwrap() = String::from_utf8_lossy(&all[head_end + 4..]).into_owned();
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/x-amz-json-1.0\r\nx-amzn-requestid: req-j25-1\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                    )
                    .await;
            });

            let mut item = json!("DEEPVALUE");
            for _ in 0..n {
                item = json!({ "a": item });
            }
            let id = "01a2cc6f-61a1-7008-a9e7-076f74d5f633";
            let snap: RunSnapshot = serde_json::from_value(json!({
                "runId": "r-j25",
                "creds": {
                    id: {
                        "authType": "AWS_ACCESS_KEY",
                        "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
                        "secretAccessKey": "test-key-not-real",
                        "region": "us-east-1"
                    }
                },
                "nodes": [{
                    "id": "v1",
                    "componentId": "aws-dynamodb.aws_dynamodb_put_item",
                    "componentVersion": 1,
                    "data": {
                        "connectorInstanceId": id,
                        "tableName": "Orders",
                        "item": json!({ "id": "1", "v": item }).to_string()
                    }
                }],
                "edges": []
            }))
            .unwrap();
            let opts = EngineOptions {
                test_origin_rewrites: HashMap::from([(
                    "https://dynamodb.us-east-1.amazonaws.com".to_string(),
                    format!("http://127.0.0.1:{p}"),
                )]),
                collect_events: true,
                ..Default::default()
            };
            let res = tokio::spawn(async move { execute_run(&snap, &HashMap::new(), &opts).await })
                .await
                .unwrap();
            let _ = srv.await;
            assert_eq!(res.status, "SUCCEEDED", "n={n}: {:?}", res.error);
            let body = captured.lock().unwrap().clone();
            assert!(body.contains("DEEPVALUE"), "n={n}: wire body missing DEEPVALUE");
            assert!(!body.contains("\"NULL\""), "n={n}: wire body unexpectedly contained NULL");
        }
    });
}
